# The root-disk format option, in its OWN module: a module that declares
# `options` may not also carry direct config attrs ("unsupported attribute
# `boot`" — measured), so the declaration lives here and both layouts list
# this file next to guest.nix.
{ lib, ... }:
{
  options.rachna.rootDiskFormat = lib.mkOption {
    type = lib.types.enum [
      "squashfs"
      "ext4"
    ];
    default = "squashfs";
    description = ''
      Root disk format: `squashfs` (default — the closure as a read-only
      squashfs on /dev/vda over a tmpfs root, the Cloud Hypervisor shape)
      or `ext4` (the whole closure on a bare ext4 /dev/vda — the only root
      shape Apple's Virtualization.framework attaches, measured: a squashfs
      root.img is rejected with "the storage device attachment is invalid").
    '';
  };
}
