.PHONY: all start stop clean bench

all:
	start bench stop clean

start:
	sudo podman run --annotation io.containers.trace-syscall=of:$(shell pwd)/oci-seccomp-bpf-hook-apache2-trace.json --name apache2-syscalls -v ./content:/usr/local/apache2/htdocs:ro -d -p 8000:80 docker.io/library/httpd
stop:
	sudo podman container stop apache2-syscalls

clean:
	sudo podman container prune -f
	sudo podman image rm -a

bench:
	wrk -t12 -c400 -d30s "http://localhost:8000/index.html"
