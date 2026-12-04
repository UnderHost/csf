package CSF2::WebBlock;

###############################################################################
# CSF 2.4 - Core Shield Firewall
# CSF2::WebBlock - apply CSF's blocks in the web server too.
#
# Behind Cloudflare or any other proxy, the kernel only sees the proxy's
# address: a rule against the visitor never matches a packet. The web server
# does know the visitor (nginx real_ip, Apache mod_remoteip), so this module
# writes the blocked addresses where it can refuse them:
#
#   nginx   <conf.d>/csf_web_deny.conf        "deny <ip>;" at http level
#   Apache  <conf dir>/zz_csf_web_deny.conf   ModSecurity @ipMatchFromFile
#
# nginx is used when it is running (it is then in front); Apache otherwise.
# Never listed: allow list, csf.ignore, this server's own addresses, Cloudflare
# edge ranges and private networks. A config test runs before every reload and
# the previous file is restored if it fails. Opt-in: WEB_BLOCK = "1".
#
# Copyright (C) 2026 CSF - Core Shield Firewall (GNU GPL v3).
###############################################################################

use strict;
use warnings;
use Fcntl qw(:DEFAULT :flock);
use CSF2::IP qw(parse ip_in_any);
use CSF2::Cloudflare;

our $NGINX_NAME  = 'csf_web_deny.conf';
our $APACHE_NAME = 'zz_csf_web_deny.conf';
our $LIST_NAME   = 'web_deny.list';
our $MIN_PREFIX4 = 8;      # a shorter prefix would shut out half the internet
our $MIN_PREFIX6 = 19;

our @NEVER = qw(
    127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16
    100.64.0.0/10 0.0.0.0/8 ::1/128 fc00::/7 fe80::/10
);

###############################################################################
# new(cfg => \%cfg, state => CSF2::State, etc =>, var =>, root => '',
#     run => coderef(@argv)->($exit,$output), running => coderef($name)->bool)
sub new {
    my ($class, %a) = @_;
    my $self = {
        cfg   => $a{cfg}  || {},
        state => $a{state},
        etc   => $a{etc}  || '/etc/csf',
        var   => $a{var}  || '/var/lib/csf',
        root  => $a{root} // '',
        run     => $a{run}     || \&_run,
        running => $a{running} || \&_running,
        server_ips => $a{server_ips},
    };
    return bless $self, $class;
}

sub _run {
    my (@argv) = @_;
    my $pid = open(my $fh, '-|') // return (255, 'fork failed');
    if (!$pid) { open(STDERR, '>&', \*STDOUT); exec { $argv[0] } @argv or exit 127; }
    my $out = do { local $/; <$fh> };
    close $fh;
    return ($? >> 8, $out // '');
}

sub _running {
    my ($name) = @_;
    for my $d (glob('/proc/[0-9]*')) {
        open(my $fh, '<', "$d/comm") or next;
        my $c = <$fh>;
        close $fh;
        return 1 if defined $c && $c =~ /^\Q$name\E\s*$/;
    }
    return 0;
}

sub _bin {
    my ($s, @cands) = @_;
    for (@cands) { return $s->{root} . $_ if -x $s->{root} . $_ }
    return undef;
}

###############################################################################
# target() -> \%t { kind, file, test => [...], reload => [...] } | { kind => 'none', why => }
sub target {
    my ($s) = @_;
    my $r = $s->{root};
    if ($s->{running}->('nginx')) {
        my $bin  = $s->_bin('/usr/sbin/nginx', '/usr/bin/nginx', '/usr/local/nginx/sbin/nginx');
        my $main = "$r/etc/nginx/nginx.conf";
        if ($bin && -d "$r/etc/nginx/conf.d" && _slurp($main) =~ m{^\s*include\s+\S*conf\.d/\*(?:\.conf)?\s*;}m) {
            return { kind => 'nginx', file => "$r/etc/nginx/conf.d/$NGINX_NAME",
                     test => [ $bin, '-t', '-q' ], reload => [ $bin, '-s', 'reload' ] };
        }
        return { kind => 'none', why => 'nginx is running but does not include /etc/nginx/conf.d/*.conf' };
    }
    if ($s->{running}->('httpd') || $s->{running}->('apache2')) {
        my $ctl = $s->_bin('/usr/sbin/apachectl', '/usr/sbin/apache2ctl', '/usr/local/apache/bin/apachectl');
        my ($dir) = grep { -d } "$r/etc/apache2/conf.d", "$r/etc/apache2/conf-enabled", "$r/etc/httpd/conf.d";
        return { kind => 'none', why => 'Apache is running but apachectl or its conf directory was not found' }
            unless $ctl && $dir;
        my ($rc, $mods) = $s->{run}->($ctl, '-M');
        return { kind => 'none', why => 'Apache needs ModSecurity (mod_security2) for web blocking' }
            unless ($mods // '') =~ /\bsecurity2_module\b/;
        return { kind => 'apache', file => "$dir/$APACHE_NAME",
                 test => [ $ctl, 'configtest' ], reload => [ $ctl, 'graceful' ] };
    }
    return { kind => 'none', why => 'no running nginx or Apache found' };
}

sub _slurp {
    my ($f) = @_;
    open(my $fh, '<', $f) or return '';
    local $/;
    my $c = <$fh>;
    close $fh;
    return $c // '';
}

sub _list_file {
    my ($f) = @_;
    return grep { length } map { my $l = $_; $l =~ s/\s*#.*//; $l =~ s/^\s+|\s+$//g; $l } split /\n/, _slurp($f);
}

sub _server_ips {
    my ($s) = @_;
    return @{ $s->{server_ips} } if $s->{server_ips};
    my $ip = $s->_bin('/usr/sbin/ip', '/sbin/ip', '/usr/bin/ip') or return;
    my ($rc, $out) = $s->{run}->($ip, '-o', 'addr', 'show');
    return ($out // '') =~ m{inet6?\s+([0-9a-fA-F:.]+)/}g;
}

###############################################################################
# collect(\@extra) -> sorted list of canonical addresses/CIDRs to refuse
sub collect {
    my ($s, $extra) = @_;
    my $st = $s->{state};
    my @blocked;
    # temporary blocks first: they are the recent attackers if the cap is reached
    my @temp = sort { $b->{epoch} <=> $a->{epoch} } @{ $st->temp_load() };
    push @blocked, map { $_->{ip} }
        grep { !$_->{expired} && ($_->{kind} || 'deny') eq 'deny' && ($_->{port} // '') eq '' } @temp;
    push @blocked, @{ $extra || [] };
    push @blocked, map { $_->{canonical} } reverse @{ $st->load_list('deny') };

    my @never = (@NEVER, @CSF2::Cloudflare::FALLBACK);
    push @never, map { $_->{canonical} } @{ $st->load_list('allow') };
    push @never, map { $_->{ip} } grep { !$_->{expired} && ($_->{kind} || '') eq 'allow' } @temp;
    push @never, grep { parse($_) } _list_file("$s->{etc}/csf.ignore"), $s->_server_ips;

    my (%exact, @ranges);
    for my $n (@never) {
        my $p = parse($n) or next;
        if ($p->{kind} eq 'ip') { $exact{ $p->{canonical} } = 1 } else { push @ranges, $p->{canonical} }
    }
    my @exact_list = keys %exact;

    my $max = ($s->{cfg}{WEB_BLOCK_MAX} // '') =~ /^(\d+)$/ && $1 > 0 ? $1 : 5000;
    my (%seen, @out);
    for my $b (@blocked) {
        my $p = parse($b) or next;
        next if $seen{ $p->{canonical} }++;
        if ($p->{kind} eq 'cidr') {
            next if $p->{prefix} < ($p->{type} == 6 ? $MIN_PREFIX6 : $MIN_PREFIX4);
            # a blocked range that contains a trusted address is left out
            next if grep { ip_in_any($_, [ $p->{canonical} ]) } @exact_list;
            next if grep { my ($a) = split m{/}; ip_in_any($a, [ $p->{canonical} ]) } @ranges;
        }
        next if $exact{ $p->{canonical} } || ip_in_any($p->{addr}, \@ranges);
        push @out, $p->{canonical};
        last if @out >= $max;
    }
    return sort @out;
}

###############################################################################
# render($kind, $listpath, @addresses) -> (config text, list file text)
sub render {
    my ($kind, $listpath, @ips) = @_;
    my $head = "# Written by Core Shield Firewall (web blocking). Do not edit: it is regenerated.\n"
             . "# Turn off with: csf --web-block-disable\n";
    if ($kind eq 'nginx') {
        return ($head . join('', map { "deny $_;\n" } @ips), undef);
    }
    # Apache: the data file must never be empty (192.0.2.255 is a documentation address)
    my $list = join('', map { "$_\n" } (@ips ? @ips : '192.0.2.255'));
    my $conf = $head
        . "<IfModule security2_module>\n"
        . "    SecRule REMOTE_ADDR \"\@ipMatchFromFile $listpath\" \\\n"
        . "        \"id:9951001,phase:1,t:none,deny,status:403,log,msg:'Blocked by Core Shield Firewall'\"\n"
        . "</IfModule>\n";
    return ($conf, $list);
}

sub _write {
    my ($file, $content, $mode) = @_;
    my $tmp = "$file.tmp.$$";      # not *.conf: a half-written file is never included
    sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_TRUNC, $mode // 0644) or return 0;
    print {$fh} $content;
    close $fh or return 0;
    chmod($mode // 0644, $tmp);
    rename($tmp, $file) or do { unlink $tmp; return 0 };
    return 1;
}

###############################################################################
# sync(force => 0|1, extra => \@ips) -> \%result { ok, changed, count, kind, message }
sub sync {
    my ($s, %o) = @_;
    return { ok => 1, changed => 0, message => 'web blocking is off' } unless $s->{cfg}{WEB_BLOCK};
    my $t = $s->target;
    my $res = { ok => 0, changed => 0, count => 0, kind => $t->{kind} };
    if ($t->{kind} eq 'none') { $res->{message} = $t->{why}; return $s->_status($res) }

    open(my $lock, '>', "$s->{var}/webblock.lock") or do { $res->{message} = 'cannot open lock'; return $res };
    flock($lock, LOCK_EX);

    my @ips  = $s->collect($o{extra});
    my $list = "$s->{var}/$LIST_NAME";
    my ($conf, $data) = render($t->{kind}, $list, @ips);
    $res->{count} = scalar @ips;

    my $old_conf = -e $t->{file} ? _slurp($t->{file}) : undef;
    my $old_data = -e $list ? _slurp($list) : undef;
    my $same = defined $old_conf && $old_conf eq $conf
            && (!defined $data || (defined $old_data && $old_data eq $data));
    if ($same) { $res->{ok} = 1; $res->{message} = "$res->{count} address(es), unchanged"; return $s->_status($res) }

    # reloading a busy web server for every single ban is wasteful
    my $min  = ($s->{cfg}{WEB_BLOCK_MIN_RELOAD} // '') =~ /^(\d+)$/ ? $1 : 60;
    my $last = (stat "$s->{var}/webblock.reload")[9] || 0;
    if (!$o{force} && time - $last < $min) {
        $res->{ok} = 1; $res->{message} = 'change pending (applied on the next run)';
        return $res;
    }

    # the data file is public to the web server user, nothing secret in it
    if (defined $data) { _write($list, $data, 0644) or do { $res->{message} = "cannot write $list"; return $s->_status($res) } }
    _write($t->{file}, $conf) or do { $res->{message} = "cannot write $t->{file}"; return $s->_status($res) };

    my ($rc, $out) = $s->{run}->(@{ $t->{test} });
    if ($rc != 0) {
        if (defined $old_conf) { _write($t->{file}, $old_conf) } else { unlink $t->{file} }
        _write($list, $old_data, 0644) if defined $old_data;
        $out //= ''; $out =~ s/\s+/ /g;
        $res->{message} = "$t->{kind} configuration test failed, previous file restored: " . substr($out, 0, 200);
        return $s->_status($res);
    }
    ($rc, $out) = $s->{run}->(@{ $t->{reload} });
    if ($rc != 0) { $res->{message} = "$t->{kind} reload failed"; return $s->_status($res) }
    if (open my $m, '>', "$s->{var}/webblock.reload") { print {$m} time; close $m }
    @$res{qw(ok changed message)} = (1, 1, "$res->{count} address(es) refused by $t->{kind}");
    return $s->_status($res);
}

# remove() -> \%result : take the rules out again (disable / uninstall)
sub remove {
    my ($s) = @_;
    my $r = $s->{root};
    my @files = grep { -e } "$r/etc/nginx/conf.d/$NGINX_NAME",
        map { "$r$_/$APACHE_NAME" } '/etc/apache2/conf.d', '/etc/apache2/conf-enabled', '/etc/httpd/conf.d';
    my $nginx = grep { /\Q$NGINX_NAME\E$/ } @files;
    my $apache = grep { /\Q$APACHE_NAME\E$/ } @files;
    unlink @files;
    unlink "$s->{var}/$LIST_NAME", "$s->{var}/webblock.status", "$s->{var}/webblock.reload";
    if ($nginx) {
        my $bin = $s->_bin('/usr/sbin/nginx', '/usr/bin/nginx', '/usr/local/nginx/sbin/nginx');
        $s->{run}->($bin, '-s', 'reload') if $bin && $s->{running}->('nginx');
    }
    if ($apache) {
        my $ctl = $s->_bin('/usr/sbin/apachectl', '/usr/sbin/apache2ctl', '/usr/local/apache/bin/apachectl');
        $s->{run}->($ctl, 'graceful') if $ctl && ($s->{running}->('httpd') || $s->{running}->('apache2'));
    }
    return { ok => 1, removed => scalar @files };
}

sub _status {
    my ($s, $res) = @_;
    my $msg = $res->{message} // ''; $msg =~ s/[\r\n|]/ /g;
    _write("$s->{var}/webblock.status",
        join('|', time, ($res->{ok} ? 1 : 0), $res->{kind} // '', $res->{count} // 0, $msg) . "\n", 0600);
    return $res;
}

sub status {
    my ($var) = @_;
    my $line = _slurp("$var/webblock.status");
    return {} unless $line =~ /^(\d+)\|(\d)\|([^|]*)\|(\d+)\|(.*)$/m;
    return { time => $1, ok => $2, kind => $3, count => $4, message => $5 };
}

1;
