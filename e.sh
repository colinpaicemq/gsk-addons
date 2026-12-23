export GSK_TRACE_FILE=/tmp/gsktrace
export GSK_TRACE=0xFF
./emain
gsktrace /tmp/gsktrace >trace
