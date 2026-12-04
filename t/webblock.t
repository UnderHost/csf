use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use CSF2::State;
use CSF2::WebBlock;

my $dir = tempdir(CLEANUP => 1);
make_path("$dir/etc", "$dir/var", "$dir/root/etc/nginx/conf.d", "$dir/root/usr/sbin", "$dir/root/etc/httpd/conf.d");
sub put { my ($f, $c) = @_; open my $h, '>', $f or die "$f: $!"; print {$h} $c; close $h; chmod 0755, $f }
sub get { my ($f) = @_; open my $h, '<', $f or return ''; local $/; my $c = <$h>; close $h; return $c }
put("$dir/root/etc/nginx/nginx.conf", "http {\n    include /etc/nginx/conf.d/*.conf;\n}\n");
put("$dir/root/usr/sbin/nginx", "#!/bin/sh\n");
put("$dir/root/usr/sbin/apachectl", "#!/bin/sh\n");
put("$dir/etc/csf.ignore", "# trusted\n198.51.100.77\n");

my $state = CSF2::State->new(etc => "$dir/etc", var => "$dir/var");
$state->add_to_list('deny', $_, 'x') for qw(203.0.113.9 203.0.113.50 192.0.2.0/24 2001:db8::bad 0.0.0.0/0 10.1.2.3 104.16.1.1 198.51.100.77 198.18.0.5);
$state->add_to_list('allow', '203.0.113.50', 'office');
$state->temp_add(ip => '198.18.9.9', kind => 'deny', timeout => 600);
$state->temp_add(ip => '198.18.7.7', kind => 'deny', timeout => 600, port => 22);

my (@ran, $test_rc);
$test_rc = 0;
my %running = (nginx => 1);
my $mk = sub {
    CSF2::WebBlock->new(cfg => { WEB_BLOCK => 1, WEB_BLOCK_MIN_RELOAD => 0 }, state => $state,
        etc => "$dir/etc", var => "$dir/var", root => "$dir/root", server_ips => ['198.18.0.5'],
        running => sub { $running{ $_[0] } },
        run => sub { push @ran, "@_"; return (0, ' security2_module (shared)') if $_[-1] eq '-M';
                     return ($_[-1] eq '-q' || $_[-1] eq 'configtest') ? ($test_rc, 'bad line') : (0, '') });
};

my @c = $mk->()->collect([ '198.18.1.1' ]);
my %c = map { $_ => 1 } @c;
ok($c{'203.0.113.9'},     'permanent deny listed');
ok($c{'198.18.9.9'},      'temporary deny listed');
ok($c{'198.18.1.1'},      'extra address listed');
ok($c{'2001:db8::bad'},   'IPv6 listed');
ok($c{'192.0.2.0/24'},    'range listed');
ok(!$c{'203.0.113.50'},   'allow-listed address left out');
ok(!$c{'0.0.0.0/0'},      'a whole-internet range left out');
ok(!$c{'10.1.2.3'},       'private address left out');
ok(!$c{'104.16.1.1'},     'Cloudflare edge address left out');
ok(!$c{'198.51.100.77'},  'csf.ignore address left out');
ok(!$c{'198.18.0.5'},     "the server's own address left out");
ok(!$c{'198.18.7.7'},     'a block for one port only is not a web block');

SKIP: {
    # the fixture binaries need an executable bit that Windows test hosts may not keep
    skip 'no executable bit on this filesystem', 12 unless -x "$dir/root/usr/sbin/nginx";
    my $r = $mk->()->sync;
    my $file = "$dir/root/etc/nginx/conf.d/csf_web_deny.conf";
    ok($r->{ok} && $r->{changed}, 'nginx: written and reloaded');
    like(get($file), qr/^deny 203\.0\.113\.9;$/m, 'nginx deny line');
    unlike(get($file), qr/203\.0\.113\.50/, 'no allow-listed address in the file');
    ok((grep { /nginx -s reload/ } @ran), 'reload ran');
    @ran = ();
    $r = $mk->()->sync;
    ok($r->{ok} && !$r->{changed} && !(grep { /reload/ } @ran), 'unchanged list: no reload');

    my $before = get($file);
    $state->add_to_list('deny', '203.0.113.10', 'x');
    $test_rc = 1;
    $r = $mk->()->sync;
    ok(!$r->{ok}, 'failed config test reported');
    is(get($file), $before, 'previous file restored');
    $test_rc = 0;

    $mk->()->remove;
    ok(!-e $file, 'disable removes the file');

    %running = (httpd => 1);
    $r = $mk->()->sync;
    my $conf = "$dir/root/etc/httpd/conf.d/zz_csf_web_deny.conf";
    ok($r->{ok} && $r->{kind} eq 'apache', 'apache used when nginx is not running');
    like(get($conf), qr/ipMatchFromFile .*web_deny\.list/, 'apache rule points at the list');
    like(get("$dir/var/web_deny.list"), qr/^203\.0\.113\.10$/m, 'apache list has the address');
    %running = ();
    $r = $mk->()->sync;
    ok(!$r->{ok}, 'no web server: reported, nothing written');
}

my ($conf, $data) = CSF2::WebBlock::render('apache', '/x/list');
is($data, "192.0.2.255\n", 'apache list is never empty');
my $off = CSF2::WebBlock->new(cfg => {}, state => $state, etc => "$dir/etc", var => "$dir/var")->sync;
ok($off->{ok} && !$off->{changed}, 'off by default: does nothing');
done_testing();
