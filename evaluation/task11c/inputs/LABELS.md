# Labels

A label states what the function's **own body** does. A function can have several labels.

1. Own body means: the statements of the function, its macros and always-inline functions, and the imported Windows/C
   runtime functions it calls directly. Work done in another function of the program does not count, however small
   that function is. A caller of a thin wrapper around `ReadFile` is therefore not FILE_READ. Callbacks that the body
   passes on or calls through a pointer do not count either.
2. A label is given when the behaviour is part of the result or the effect of the function. A step that only serves
   another labelled behaviour (moving over a delimiter, copying memory) gives no extra label.

| Label | Included | Excluded |
|---|---|---|
| FILE_READ | The body calls an API that moves content from a file or handle into memory: `ReadFile`, `fread`, `fgets`, `fgetws`, `getc`, `_read`, or maps a file view for reading. A pipe or the output of a started program counts. | Only opening, seeking, querying size or time, deleting. Reading the console. Receiving from a socket. |
| FILE_WRITE | The body calls an API that moves content from memory to a file or handle: `WriteFile`, `fwrite`, `fputs`, `fputc`, `_write`. | Printing to the console. Only creating, truncating, flushing or renaming. Sending on a socket. |
| REGISTRY | The body opens, creates, enumerates, reads, sets or deletes registry keys or values. One label for reading and writing. | Only closing a key. |
| NETWORK | The body creates, connects, binds, listens on or accepts a socket, sends or receives, resolves a host name, or performs a WinHTTP/WinINet request or reads its body. | Only start-up/clean-up, socket options, byte order or address text conversion, closing. |
| PROCESS_CREATE | The body starts another program: `CreateProcess*`, `ShellExecute*`, `system`, `_popen`, `_spawn*`. | Starting a thread. Waiting for a process started elsewhere. |
| DATA_DECODE | The body turns data from an encoded, compressed, encrypted, escaped or framed form back into the form it stands for. A cipher step that works in both directions or is its own inverse counts. Decoding a character encoding into code points counts. | Encoding only. Reading a fixed-width integer in some byte order. Reading decimal numbers (see CONFIG_PARSE). |
| CHECKSUM | The body folds a block or a run of data into a small fixed-size value that identifies or protects it: checksum, CRC, hash, digest compression step, check digit. Computing and comparing with a stored value also counts. | Comparing two stored values that other functions computed. Plain totals with a meaning of their own (sizes, counts). |
| CONFIG_PARSE | The body interprets text by its syntax and yields typed values or separated fields: settings, headers, options, number/date/time/size/version/address/range texts. | Splitting only at line ends. Turning long runs of encoded digits into bytes (DATA_DECODE). |
| PATTERN_MATCH | The body tests input against a needle, pattern, character set, signature, mask, table or rule list, **and** the outcome (yes/no, position, matched entry) is what the function returns. | Comparisons inside a parser that only select a branch or field. Equality of two values. |
