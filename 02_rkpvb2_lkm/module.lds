SECTIONS {
	.plt : ALIGN(16) { *(.plt) }
	.init.plt : ALIGN(16) { *(.init.plt) }
	.init.eh_frame : ALIGN(8) { *(.eh_frame) }
	__versions : ALIGN(8) { *(__versions) }
}
