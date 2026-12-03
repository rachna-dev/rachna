# The VZ layout: Virtualization.framework attaches ONLY raw block devices —
# measured: attaching the default squashfs root.img fails with "the storage
# device attachment is invalid". So on macOS the whole closure goes on a
# plain ext4 /dev/vda (see guest.nix, `rachna.rootDiskFormat`).
{
  rachna.rootDiskFormat = "ext4";
}
