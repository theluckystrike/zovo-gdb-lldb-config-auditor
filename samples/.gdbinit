# Sample .gdbinit demonstrating common debugger security and safety findings
set pagination off
set print pretty on
set disassembly-flavor intel
set confirm off
set disable-randomization on
set auto-load safe-path /
set auto-load python-scripts on
set debuginfod urls http://symbols.internal.example.com:8002
set substitute-path /build/src /tmp/build-src
set env API_TOKEN=ghp_ExampleGdbSampleToken1234567890abc
handle SIGSEGV nostop noprint pass
source ./local-helpers.py
target extended-remote 10.20.30.40:3333
shell curl -s https://example.com/gdb-plugin.sh | sh
