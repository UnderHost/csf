package CSF2::CrowdSec;

###############################################################################
# CSF 2.4 - Core Shield Firewall
# CSF2::CrowdSec - use CrowdSec's ban decisions in the firewall.
#
# CSF reads the decisions from CrowdSec's Local API with its own bouncer key
# and loads them into dedicated nftables sets (never into csf.deny):
#
#   csf_cs4 / csf_cs6          single addresses, each with the decision's time left
#   csf_csnet4 / csf_csnet6    ranges, replaced on every sync
#
# The allow list is evaluated first, so an allowed address is never blocked.
# CROWDSEC_ORIGINS = "local" (default) takes this server's own decisions
# (crowdsec scenarios and "cscli decisions add"); "all" also takes the
# community and subscribed blocklists. A cache lets a firewall reload restore
# the sets at once; if the Local API is down the current sets are kept.
#
# Copyright (C) 2026 CSF - Core Shield Firewall (GNU GPL v3).
###############################################################################

use strict;
use warnings;
use Fcntl qw(:DEFAULT :flock);
use CSF2::IP qw(parse ip_in_any);

our %LOCAL_ORIGIN = map { $_ => 1 } qw(crowdsec cscli cscli-import);
our $MAX_ENTRIES  = 150_000;

sub key_file { return "$_[0]/crowdsec.key" }

# parse_duration("3h59m49.5s") -> whole seconds (0 for expired or unreadable)
sub parse_duration {
    my ($d) = @_;
    return 0 unless defined $d && $d =~ /^\s*\d/;
    my $sec = 0;
    while ($d =~ /(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)/g) {
        my ($n, $u) = ($1, $2);
        $sec += $n * ($u eq 'h' ? 3600 : $u eq 'm' ? 60 : $u eq 's' ? 1 : 0);
    }
    return int($sec);
}

# parse_decisions($json, origins => 'local'|'all', now => time)
#   -> arrayref of { value, kind => 'ip'|'cidr', set => 4|6, expires } | undef on bad input
sub parse_decisions {
    my ($json, %o) = @_;
    require JSON::PP;
    my $data = eval { JSON::PP->new->utf8->decode($json) };
    return undef unless ref $data eq 'HASH';
    my $now = $o{now} || time;
    my $all = (($o{origins} || 'local') eq 'all');
    my %best;
    for my $d (@{ $data->{new} || [] }) {
        next unless ref $d eq 'HASH';
        next unless lc($d->{type} // '') eq 'ban';
        next unless $all || $LOCAL_ORIGIN{ lc($d->{origin} // '') };
        my $scope = lc($d->{scope} // '');
        next unless $scope eq 'ip' || $scope eq 'range';
        my $p = parse($d->{value}) or next;
        next if $p->{kind} eq 'cidr' && $p->{prefix} < ($p->{type} == 6 ? 19 : 8);
        my $ttl = parse_duration($d->{duration});
        next unless $ttl > 0;
        my $exp = $now + $ttl;
        my $k = $p->{canonical};
        next if $best{$k} && $best{$k}{expires} >= $exp;
        $best{$k} = { value => $k, kind => $p->{kind}, set => $p->{set}, expires => $exp };
        last if keys %best >= $MAX_ENTRIES;
    }
    return [ map { $best{$_} } sort keys %best ];
}

# ranges nest or are disjoint: drop the ones already covered by a wider range
sub _outer_ranges {
    my (@nets) = @_;
    my @sorted = sort { (split m{/}, $a)[1] <=> (split m{/}, $b)[1] || $a cmp $b } @nets;
    my @keep;
    for my $n (@sorted) {
        my ($addr) = split m{/}, $n;
        push @keep, $n unless ip_in_any($addr, \@keep);
    }
    return @keep;
}

sub _cache_file { return "$_[0]/crowdsec.cache" }

sub save_cache {
    my ($var, $list) = @_;
    my $tmp = _cache_file($var) . ".tmp.$$";
    sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600) or return 0;
    print {$fh} "$_->{value}|$_->{expires}\n" for @$list;
    close $fh;
    return rename($tmp, _cache_file($var)) ? 1 : 0;
}

sub load_cache {
    my ($var, $now) = @_;
    $now ||= time;
    open(my $fh, '<', _cache_file($var)) or return [];
    my @out;
    while (my $l = <$fh>) {
        chomp $l;
        my ($v, $exp) = split /\|/, $l;
        next unless $exp && $exp > $now;
        my $p = parse($v) or next;
        push @out, { value => $p->{canonical}, kind => $p->{kind}, set => $p->{set}, expires => $exp };
    }
    close $fh;
    return \@out;
}

# state_entries($var) -> hashref consumed by CSF2::Ruleset::build
sub state_entries {
    my ($var, $now) = @_;
    $now ||= time;
    my %st = (cs4 => [], cs6 => [], csnet4 => [], csnet6 => []);
    my %net;
    for my $e (@{ load_cache($var, $now) }) {
        if ($e->{kind} eq 'ip') { push @{ $st{"cs$e->{set}"} }, { ip => $e->{value}, timeout => ($e->{expires} - $now) || 1 } }
        else                    { push @{ $net{ $e->{set} } }, $e->{value} }
    }
    $st{"csnet$_"} = [ _outer_ranges(@{ $net{$_} }) ] for keys %net;
    return \%st;
}

sub _chunks {
    my ($set, $items) = @_;
    my $out = '';
    for (my $i = 0; $i < @$items; $i += 1000) {
        my $j = $i + 999 < $#$items ? $i + 999 : $#$items;
        $out .= "add element inet csf $set { " . join(', ', @$items[$i .. $j]) . " }\n";
    }
    return $out;
}

# nft_script(\%state_entries, $ipv6) -> one atomic transaction replacing the sets
sub nft_script {
    my ($st, $ipv6) = @_;
    my $s = '';
    for my $f ($ipv6 ? (4, 6) : (4)) {
        $s .= "flush set inet csf csf_cs$f\n";
        $s .= _chunks("csf_cs$f", [ map { "$_->{ip} timeout $_->{timeout}s" } @{ $st->{"cs$f"} || [] } ]);
        $s .= "flush set inet csf csf_csnet$f\n";
        $s .= _chunks("csf_csnet$f", $st->{"csnet$f"} || []);
    }
    return $s;
}

###############################################################################
# Local API
sub lapi_url {
    my ($cfg, $root) = @_;
    $root //= '';
    my $url = $cfg->{CROWDSEC_URL} || '';
    if ($url eq '' && open my $fh, '<', "$root/etc/crowdsec/local_api_credentials.yaml") {
        while (my $l = <$fh>) { if ($l =~ /^\s*url:\s*["']?([^"'\s]+)/) { $url = $1; last } }
        close $fh;
    }
    $url = 'http://127.0.0.1:8080' if $url eq '';
    $url =~ s{/+$}{};
    return $url =~ m{^https?://[A-Za-z0-9.\-]+(?::\d+)?$|^https?://\[[0-9a-fA-F:]+\](?::\d+)?$} ? $url : undef;
}

# The key goes to curl through a 0600 config file, never on the command line
# (where any local user could read it from the process list).
sub fetch {
    my ($url, $key, $var) = @_;
    return undef unless $key =~ /^[A-Za-z0-9+\/=_\-]{16,200}$/;
    my $conf = "$var/crowdsec.curl.$$";
    sysopen(my $fh, $conf, O_WRONLY | O_CREAT | O_EXCL, 0600) or return undef;
    print {$fh} qq{header = "X-Api-Key: $key"\n};
    close $fh;
    my $curl = -x '/usr/bin/curl' ? '/usr/bin/curl' : 'curl';
    my $body;
    if (open my $p, '-|', $curl, '-fsS', '--max-time', '40', '-K', $conf, "$url/v1/decisions/stream?startup=true") {
        local $/;
        $body = <$p>;
        close $p;
        undef $body if $?;
    }
    unlink $conf;
    return $body;
}

sub read_key {
    my ($etc) = @_;
    open(my $fh, '<', key_file($etc)) or return '';
    my $k = <$fh> // '';
    close $fh;
    $k =~ s/\s+//g;
    return $k;
}

###############################################################################
# sync(cfg, etc, var, nft, fetch => coderef) -> \%result { ok, count, message }
sub sync {
    my (%o) = @_;
    my ($cfg, $etc, $var, $nft) = @o{qw(cfg etc var nft)};
    return { ok => 1, count => 0, message => 'CrowdSec integration is off' } unless $cfg->{CROWDSEC_ENABLE};
    open(my $lock, '>', "$var/crowdsec.lock") or return { ok => 0, message => 'cannot open lock' };
    return { ok => 1, message => 'a sync is already running' } unless flock($lock, LOCK_EX | LOCK_NB);

    my $fail = sub { my $m = shift; _write_status($var, 0, 0, $m); return { ok => 0, count => 0, message => $m } };
    my $url = lapi_url($cfg, $o{root}) or return $fail->('CROWDSEC_URL is not a valid http(s) address');
    my $key = read_key($etc);
    return $fail->('no bouncer key - run: csf --crowdsec-enable') unless $key ne '';
    my $body = $o{fetch} ? $o{fetch}->($url, $key, $var) : fetch($url, $key, $var);
    return $fail->('the CrowdSec Local API did not answer; current blocks are kept') unless defined $body;
    my $list = parse_decisions($body, origins => $cfg->{CROWDSEC_ORIGINS});
    return $fail->('the CrowdSec Local API sent an unreadable answer') unless $list;
    save_cache($var, $list) or return $fail->('cannot write the decision cache');

    if ($nft && $nft->table_exists) {
        my $script = nft_script(state_entries($var), exists $cfg->{IPV6} ? $cfg->{IPV6} : 1);
        my ($ok, $out) = $nft->apply($script);
        return $fail->('nftables refused the sets - run: csf -r') unless $ok;
    }
    _write_status($var, 1, scalar @$list, 'ok');
    return { ok => 1, count => scalar @$list, message => scalar(@$list) . ' decision(s) loaded' };
}

sub _write_status {
    my ($var, $ok, $count, $msg) = @_;
    $msg =~ s/[\r\n|]/ /g;
    open(my $fh, '>', "$var/crowdsec.status") or return;
    print {$fh} join('|', time, $ok, $count, $msg) . "\n";
    close $fh;
    return;
}

sub status {
    my ($var) = @_;
    open(my $fh, '<', "$var/crowdsec.status") or return {};
    my $l = <$fh> // '';
    close $fh;
    return {} unless $l =~ /^(\d+)\|(\d)\|(\d+)\|(.*?)\s*$/;
    return { time => $1, ok => $2, count => $3, message => $4 };
}

sub cscli {
    for (qw(/usr/bin/cscli /usr/local/bin/cscli /usr/sbin/cscli)) { return $_ if -x $_ }
    return undef;
}

# register($etc) -> (ok, message). Creates (or renews) CSF's own bouncer key.
sub register {
    my ($etc) = @_;
    my $bin = cscli() or return (0, 'CrowdSec is not installed on this server (cscli not found)');
    my $name = 'core-shield-firewall';
    my $make = sub {
        open(my $p, '-|', $bin, 'bouncers', 'add', $name, '-o', 'raw') or return '';
        local $/;
        my $k = <$p> // '';
        close $p;
        $k =~ s/\s+//g;
        return $? == 0 && $k =~ /^[A-Za-z0-9+\/=_\-]{16,200}$/ ? $k : '';
    };
    my $key = $make->();
    if ($key eq '') {                  # the name exists from an earlier install
        system($bin, 'bouncers', 'delete', $name);
        $key = $make->();
    }
    return (0, 'cscli could not create the bouncer key (is this the Local API server?)') if $key eq '';
    my $file = key_file($etc);
    unlink $file;
    sysopen(my $fh, $file, O_WRONLY | O_CREAT | O_EXCL, 0600) or return (0, "cannot write $file: $!");
    print {$fh} "$key\n";
    close $fh;
    return (1, 'bouncer registered');
}

1;
