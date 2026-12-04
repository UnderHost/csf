use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw(tempdir);
use CSF2::CrowdSec;
use CSF2::Ruleset;

is(CSF2::CrowdSec::parse_duration('3h59m49.5s'), 14389, 'hours, minutes, seconds');
is(CSF2::CrowdSec::parse_duration('45s'), 45, 'seconds');
is(CSF2::CrowdSec::parse_duration('900ms'), 0, 'milliseconds round down');
is(CSF2::CrowdSec::parse_duration('-2h0m0s'), 0, 'expired');
is(CSF2::CrowdSec::parse_duration('junk'), 0, 'junk');

my $json = <<'JSON';
{"deleted":null,"new":[
 {"type":"ban","scope":"Ip","value":"203.0.113.4","origin":"crowdsec","duration":"4h0m0s"},
 {"type":"ban","scope":"Ip","value":"203.0.113.4","origin":"cscli","duration":"1h0m0s"},
 {"type":"ban","scope":"Ip","value":"2001:db8::4","origin":"cscli","duration":"1h0m0s"},
 {"type":"ban","scope":"Range","value":"198.51.100.0/24","origin":"cscli","duration":"1h0m0s"},
 {"type":"ban","scope":"Range","value":"198.51.100.128/25","origin":"cscli","duration":"1h0m0s"},
 {"type":"ban","scope":"Range","value":"0.0.0.0/0","origin":"cscli","duration":"1h0m0s"},
 {"type":"ban","scope":"Ip","value":"203.0.113.5","origin":"CAPI","duration":"1h0m0s"},
 {"type":"captcha","scope":"Ip","value":"203.0.113.6","origin":"crowdsec","duration":"1h0m0s"},
 {"type":"ban","scope":"Country","value":"XX","origin":"crowdsec","duration":"1h0m0s"},
 {"type":"ban","scope":"Ip","value":"1.2.3.4; flush ruleset","origin":"crowdsec","duration":"1h0m0s"},
 {"type":"ban","scope":"Ip","value":"203.0.113.7","origin":"crowdsec","duration":"-1s"}
]}
JSON
my $l = CSF2::CrowdSec::parse_decisions($json, now => 1000);
my %v = map { $_->{value} => $_ } @$l;
is(scalar @$l, 4, 'local bans only: one address, one IPv6, two ranges');
is($v{'203.0.113.4'}{expires}, 1000 + 14400, 'longest decision wins');
ok($v{'2001:db8::4'} && $v{'198.51.100.0/24'}, 'IPv6 and range kept');
ok(!$v{'203.0.113.5'}, 'community entry left out by default');
ok(!$v{'0.0.0.0/0'}, 'whole-internet range refused');
my $all = CSF2::CrowdSec::parse_decisions($json, now => 1000, origins => 'all');
ok((grep { $_->{value} eq '203.0.113.5' } @$all), 'origins=all includes community');
is(CSF2::CrowdSec::parse_decisions('not json'), undef, 'bad answer detected');
is_deeply(CSF2::CrowdSec::parse_decisions('{"new":null,"deleted":null}'), [], 'no decisions');

my $dir = tempdir(CLEANUP => 1);
CSF2::CrowdSec::save_cache($dir, CSF2::CrowdSec::parse_decisions($json));
my $st = CSF2::CrowdSec::state_entries($dir);
is(scalar @{ $st->{cs4} }, 1, 'one IPv4 address');
is(scalar @{ $st->{cs6} }, 1, 'one IPv6 address');
is_deeply($st->{csnet4}, ['198.51.100.0/24'], 'nested range merged');
my $script = CSF2::CrowdSec::nft_script($st, 1);
like($script, qr/flush set inet csf csf_cs4\nadd element inet csf csf_cs4 \{ 203\.0\.113\.4 timeout \d+s \}/, 'set replaced atomically');
unlike(CSF2::CrowdSec::nft_script($st, 0), qr/csf_cs6/, 'no IPv6 lines with IPV6=0');

my $on = CSF2::Ruleset::build({ CROWDSEC_ENABLE => 1, IPV6 => 1, TCP_IN => '22' }, $st);
like($on, qr/set csf_cs4 \{\s+type ipv4_addr\s+flags timeout\s+elements = \{ 203\.0\.113\.4 timeout/, 'ruleset restores decisions');
like($on, qr/ip saddr \@csf_csnet4 drop/, 'ranges dropped');
ok(index($on, 'ip saddr @csf_allow4 accept') < index($on, 'ip saddr @csf_cs4 drop'), 'allow list wins over CrowdSec');
unlike(CSF2::Ruleset::build({ TCP_IN => '22' }, $st), qr/csf_cs/, 'off: no CrowdSec sets');

my $fetched = CSF2::CrowdSec::sync(cfg => { CROWDSEC_ENABLE => 1 }, etc => $dir, var => $dir, fetch => sub { $json });
ok(!$fetched->{ok} && $fetched->{message} =~ /no bouncer key/, 'no key: clear message');
open my $k, '>', CSF2::CrowdSec::key_file($dir) or die; print {$k} "0123456789abcdef0123456789abcdef\n"; close $k;
my $r = CSF2::CrowdSec::sync(cfg => { CROWDSEC_ENABLE => 1 }, etc => $dir, var => $dir, root => $dir, fetch => sub { $json });
is($r->{count}, 4, 'sync loads the decisions');
$r = CSF2::CrowdSec::sync(cfg => { CROWDSEC_ENABLE => 1 }, etc => $dir, var => $dir, root => $dir, fetch => sub { undef });
ok(!$r->{ok}, 'API down is reported');
is(scalar @{ CSF2::CrowdSec::load_cache($dir) }, 4, 'and the current decisions are kept');
is(CSF2::CrowdSec::lapi_url({ CROWDSEC_URL => 'http://127.0.0.1:8080/' }), 'http://127.0.0.1:8080', 'url trimmed');
is(CSF2::CrowdSec::lapi_url({ CROWDSEC_URL => 'http://x/$(id)' }), undef, 'unsafe url refused');
done_testing();
