package CSF2::Signature;

###############################################################################
# CSF 2.4 - Core Shield Firewall
# CSF2::Signature - check that a release really comes from UnderHost.
#
# Each release package is signed (RSA, SHA-256) with a private key that never
# touches the download server. The public key ships inside every install
# (lib/CSF2/release.pub), so a replaced package or checksum on the website is
# refused by "csf --self-update". Verification uses the system openssl.
#
# Copyright (C) 2026 CSF - Core Shield Firewall (GNU GPL v3).
###############################################################################

use strict;
use warnings;
use File::Basename qw(dirname);
use File::Temp qw(tempfile);
use MIME::Base64 qw(decode_base64);

sub public_key {
    return $ENV{CSF2_RELEASE_KEY} || dirname(__FILE__) . '/release.pub';
}

sub openssl {
    for (qw(/usr/bin/openssl /bin/openssl /usr/local/bin/openssl /mingw64/bin/openssl)) { return $_ if -x $_ }
    return 'openssl';
}

# verify($file, $signature_base64, $pubkey?) -> (ok, message)
sub verify {
    my ($file, $b64, $pub) = @_;
    $pub ||= public_key();
    return (0, 'the release is not signed') unless defined $b64 && $b64 =~ m{^[A-Za-z0-9+/=\s]{200,2000}$};
    return (0, "public key not found: $pub") unless -s $pub;
    return (0, 'package not found') unless -s $file;
    my ($fh, $sig) = tempfile('csf-sigXXXXXX', DIR => dirname($file), UNLINK => 0);
    binmode $fh;
    print {$fh} decode_base64($b64);
    close $fh;
    my $ok = 0;
    my $pid = open(my $p, '-|');
    if (defined $pid && !$pid) {
        open(STDERR, '>&', \*STDOUT);
        exec(openssl(), 'dgst', '-sha256', '-verify', $pub, '-signature', $sig, $file) or exit 127;
    }
    if ($pid) {
        my $out = do { local $/; <$p> } // '';
        close $p;
        $ok = ($? == 0 && $out =~ /Verified OK/) ? 1 : 0;
    }
    unlink $sig;
    return $ok ? (1, 'signature verified') : (0, 'the signature does not match this package');
}

1;
