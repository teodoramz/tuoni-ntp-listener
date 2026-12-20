OUTPUT_FORMAT(binary)
SECTIONS
{
    . = 0;
    .text : {
        *(.text$A)
        *(.text .text.*)
    }
    /DISCARD/ : { *(*) }
}
