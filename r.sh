export GSK_TRACE_FILE=/tmp/gsktrace
export GSK_TRACE=0xFF
./readring
gsktrace /tmp/gsktrace >trace
