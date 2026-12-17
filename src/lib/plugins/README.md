# Configuration

Plugins must use the same nDPI library instance of the application loading them.

On Linux (and on the other ELF platforms), plugins are not linked with libndpi:
they use the nDPI symbols provided by the application. That works when the
application:
 * is linked with the shared library (libndpi.so), or
 * is linked with the static library (libndpi.a) and exports all its symbols,
   as ndpiReader does: `-Wl,--whole-archive libndpi.a -Wl,--no-whole-archive -Wl,--dynamic-list=src/lib/libndpi.dynlist`

No other configuration is required:

./example/ndpiReader --plugins-dir src/lib/plugins/ -i tests/cfgs/default/pcap/plugin.pcapng

On macOS, plugins are still linked with libndpi, which must be available in the DYLD_LIBRARY_PATH path:

export DYLD_LIBRARY_PATH=<directory where libndpi is stored (e.g. nDPI/src/lib/)>
./example/ndpiReader --plugins-dir src/lib/plugins/ -i tests/cfgs/default/pcap/plugin.pcapng
