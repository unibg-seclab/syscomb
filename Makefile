MAKE           := make #--no-print-directory

LICENSE_TYPE   := "apache"
LICENSE_HOLDER := "Unibg Seclab (https://seclab.unibg.it)"

.PHONY: all
all: kernelspace userspace

.PHONY: clean
clean: clean-kernelspace clean-userspace

.PHONY: addlicense
addlicense:
	go install github.com/google/addlicense@latest
	$(shell go env GOPATH)/bin/addlicense -c $(LICENSE_HOLDER) -l $(LICENSE_TYPE) -s=only -ignore **/.output/** -v benchmark doc enforcement example tracing

.PHONY: kernelspace
kernelspace:
	@ $(MAKE) -C tracing/kernelspace syscalls

.PHONY: userspace
userspace:
	@ $(MAKE) -C tracing/userspace syscalls

.PHONY: clean-kernelspace
clean-kernelspace:
	@ $(MAKE) -C tracing/kernelspace clean

.PHONY: clean-userspace
clean-userspace:
	@ $(MAKE) -C tracing/userspace clean
