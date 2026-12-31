/* For extended_jump_template.S. rr moves the object to the address of an
   extended jump patch, so where the sections are doesn't matter, only that the
   code is at 0. No other symbols and sections, because debuggers see them. */
SECTIONS
{
  .text 0 : { KEEP (*(.text)) }
  .eh_frame : { KEEP (*(.eh_frame)) }
  /* lld doesn't allow discarding these. */
  .symtab : { *(.symtab) }
  .strtab : { *(.strtab) }
  .shstrtab : { *(.shstrtab) }
  /DISCARD/ : { *(*) }
}
