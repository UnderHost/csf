use strict;
use warnings;
use Test::More;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use File::Temp qw(tempdir);
use MIME::Base64 qw(encode_base64);
use CSF2::Signature;

ok(-s "$Bin/../lib/CSF2/release.pub", 'the release public key ships with CSF');
my $ssl = CSF2::Signature::openssl();
my $dir = tempdir(CLEANUP => 1);
SKIP: {
    skip 'openssl not available', 6
        unless system(qq{"$ssl" genrsa -out "$dir/k.pem" 2048 >"$dir/log" 2>&1}) == 0
            && system(qq{"$ssl" pkey -in "$dir/k.pem" -pubout -out "$dir/p.pem" >>"$dir/log" 2>&1}) == 0;
    open my $f, '>', "$dir/pkg" or die; binmode $f; print {$f} "release " x 100; close $f;
    system(qq{"$ssl" dgst -sha256 -sign "$dir/k.pem" -out "$dir/sig" "$dir/pkg"}) == 0 or die 'sign';
    open my $s, '<', "$dir/sig" or die; binmode $s; local $/; my $sig = encode_base64(<$s>, ''); close $s;
    my ($ok) = CSF2::Signature::verify("$dir/pkg", $sig, "$dir/p.pem");
    ok($ok, 'a good signature verifies');
    ($ok) = CSF2::Signature::verify("$dir/pkg", $sig);
    ok(!$ok, 'a signature from another key is refused');
    ($ok) = CSF2::Signature::verify("$dir/pkg", undef, "$dir/p.pem");
    ok(!$ok, 'unsigned is refused');
    ($ok) = CSF2::Signature::verify("$dir/pkg", 'A' x 300, "$dir/p.pem");
    ok(!$ok, 'garbage is refused');
    open my $a, '>>', "$dir/pkg" or die; print {$a} 'x'; close $a;
    ($ok) = CSF2::Signature::verify("$dir/pkg", $sig, "$dir/p.pem");
    ok(!$ok, 'a changed package is refused');
    is(scalar(() = glob("$dir/csf-sig*")), 0, 'no temporary files left');
}
done_testing();
