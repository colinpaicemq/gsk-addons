name=main
export _C89_CCMODE=1
p2="-D_XOPEN_SOURCE_EXTENDED -D_POSIX_THREADS"
p5="-I.  -I/usr/include "
p7="-Wc,DLL "
p8="-Wc,LIST(c.lst),SOURCE,LANGLVL(EXTC99)"
p9="-Wc,CONV,UCS           "
/bin/xlc  $p5  $p7 $p8  -c $name.c -o $name.o
#xit
#bin/cc   $p5  $p7 $p8  -c $name.c -o $name.o
l1="-Wl,LIST=ALL,MAP,XREF         "
bind=" /usr/lib/GSKCMS31.x /usr/lib/GSKSSL.x "
/bin/xlc $name.o ${bind}  -o $name -v $l1 1>bind.lst
p8="-Wc,LANGLVL(eXtended,EXTC99)"
p8="-Wc,LIST(c.lst),SOURCE,XREF,SHOWINC"
p8="-Wc,LANGLVL(EXTC99)"
