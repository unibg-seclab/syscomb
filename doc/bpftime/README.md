# bpftime

## Build and installation

Follow instruction in [build](https://github.com/eunomia-bpf/bpftime/blob/master/documents/build-and-test.md) documentation.

> NOTE: Recent versions of the Linux kernel have restrictions on the
> possibility to use mprotect with virtual address 0 since mprotect(0, 0x1000,
> PROT_EXEC) fails. To circumvent the issue we currently disable this
> protection by commenting out the interested code in
> runtime/agent-transformer/text_segment_transformer.cpp.
