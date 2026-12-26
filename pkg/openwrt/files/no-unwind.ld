/*
 * Linker script for the OpenWrt build of shorewallng (pkg/openwrt/Makefile
 * passes it with -T). INSERT makes it an addition to the linker's default
 * script, not a replacement.
 *
 * The binary aborts on a panic, so nothing unwinds the stack, and the
 * unwind tables are not linked in: .eh_frame and .gcc_except_table, and
 * .ARM.exidx and .ARM.extab on 32-bit ARM (--no-eh-frame-hdr leaves out
 * .eh_frame_hdr). The .eh_frame of crtbegin and crtend stays: crtbegin's
 * start-up code registers the start of .eh_frame with libgcc, which reads
 * it, and crtend ends it with a zero terminator.
 */
SECTIONS
{
  /DISCARD/ : {
    *(EXCLUDE_FILE(*crtbegin*.o *crtend*.o) .eh_frame)
    *(.gcc_except_table .gcc_except_table.*)
    *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*)
  }
}
INSERT AFTER .text;
