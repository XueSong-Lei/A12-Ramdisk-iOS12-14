#!/usr/bin/perl
use strict;
use warnings;
use JSON::PP;

# The online builder uses this small verifier only after extracting its SSH
# payload into the selected CustomerRamDisk.  Historic fixed-firmware image,
# trustcache and final-chain checks deliberately do not live in this script.
sub readbin {
    my ($path)=@_;
    open my $f, '<:raw', $path or die "Cannot read $path: $!\n";
    local $/; my $data=<$f>; close $f; return $data;
}
sub jsonread { return decode_json(readbin($_[0])); }
sub jsonwrite {
    my ($path,$obj)=@_;
    open my $f, '>:raw', $path or die "$path: $!\n";
    print $f JSON::PP->new->canonical->pretty->encode($obj); close $f;
}
sub must { die "CHECK FAILED: $_[1]\n" unless $_[0]; }

my ($mode,$root,$target,$report,$payload_mode,$expected_machine)=@ARGV;
die "Usage: check-build.pl payload ROOT TARGET REPORT [disabled|ios14-early] [ProductType]\n"
    unless defined $report && $mode eq 'payload';
$payload_mode='disabled' unless defined $payload_mode;
must($payload_mode eq 'disabled' || $payload_mode eq 'ios14-early', 'recognized payload helper mode');
my $files=jsonread("$root/reports/payload-files.json");
for my $relative (sort keys %$files) {
    must($relative !~ m{^/|(?:^|/)\.\.(?:/|$)},'relative payload path');
    my $path="$target/$relative";
    must(-f $path && !-l $path,"regular payload file $relative");
    must(-x $path,"executable payload $relative") if oct($files->{$relative}->{mode}) & 0111;
}
must(readlink("$target/usr/local/bin/restored_update") eq 'restored_external',
     'restored_update symlink');
my $mount_helper=($payload_mode eq 'ios14-early')
    ? "$root/input/mount_filesystems.ios14-early"
    : "$root/input/mount_filesystems.disabled";
my $expected_mount_helper=readbin($mount_helper);
if ($payload_mode eq 'ios14-early') {
    must(defined $expected_machine && $expected_machine =~ m{^(?:iPhone|iPad)[0-9]+,[0-9]+$},
         'iOS 14 helper product identity');
    my $count=($expected_mount_helper =~ s/__A12_RAMDISK_EXPECTED_MACHINE__/$expected_machine/g);
    must($count == 1, 'iOS 14 helper identity placeholder');
}
must(readbin("$target/usr/bin/mount_filesystems") eq $expected_mount_helper,
     'expected mount_filesystems helper');
if ($payload_mode eq 'ios14-early') {
    my $wrapper="$target/usr/bin/a12-ios14-early-start";
    must(-f $wrapper && -x $wrapper && !-l $wrapper, 'iOS 14 early restored_external wrapper');
    must(readbin($wrapper) eq readbin("$root/input/restored_external.ios14-early"),
         'expected iOS 14 early restored_external wrapper');
} else {
    must(!-e "$target/usr/bin/a12-ios14-early-start", 'unexpected iOS 14 early restored_external wrapper');
}
my $result={status=>'payload_layout_checked',regular_files=>scalar(keys %$files),
            automatic_mount_helper=>($payload_mode eq 'ios14-early'
                ? 'ios14-preboot-sep-data-unlock-v1' : 'disabled'),
            early_startup=>($payload_mode eq 'ios14-early'
                ? 'launchd-restored-external-wrapper-v1' : 'disabled')};
jsonwrite($report,$result);
print "SSH payload verified: $result->{regular_files} regular files\n";
