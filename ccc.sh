name=dd
name=main
# lp64 ilp32

export _C89_CCMODE=1
p1="-Wc,arch(8),target(zOSV2R3),list,source,lp64,gonum,asm,float(ieee)"
p1="-Wc,arch(8),target(zOSV2R3),list,source,ilp32,gonum,float(ieee)"
p5="                           -I.                            "
p7="-Wc,DEBUG(FORMAT(ISD))                  "
p7="-Wc,LANGLVL(EXTC99)  "
p7=" "
#7="-Wc,ASM,ASMLIB(//'SYS1.MACLIB'),DEBUG(ISD)        "
p8="-Wc,LIST(c.lst),SOURCE,NOWARN64,XREF,SHOWINC -Wa,LIST(133),RENT"
p8="-Wc,LIST(c.lst),SOURCE,NOWARN64,XREF,SHOWINC,debug(FORMAT(ISD),file(./a.dbg))"
p8="-Wc,LIST(c.lst),SOURCE,NOWARN64,XREF,SHOWINC,debug(FORMAT(DWARF),level(9))"
p9="-Wc,LANGLVL(STDC99)"

c99  $p1 $p5 $p7  $p8 $p9   -c $name.c -o $name.o

l1="-Wl,LIST,MAP,XREF       "
/bin/xlc $name.o  -o ${name} -V   $l1    1>a
