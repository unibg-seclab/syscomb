# Slim Toolkit

Slim allows developers to inspect, optimize and debug their containers.
Specifically, it simplifies and improves your developer experience building,
customizing and using containers. It makes your containers better, smaller and
more secure while providing advanced visibility and improved usability working
with the original and minified containers.

## Installation

Follow instruction in the [installation](https://slimtoolkit.org/install)
guide. FInally, update the slim command to the latest version available.

## Seccomp profile generation

From the [slim](https://github.com/slimtoolkit/slim?tab=readme-ov-file#quick-seccomp-example)
documentation, to auto-generate a Seccomp profile (along with other interesting
image metadata) use the `profile` command.

```shell
slim profile --copy-meta-artifacts=<ARTIFACTS_DIR> <CONTAINER_IMAGE>
```

> NOTE: Seccomp profiles generated with `build` and `profile` differ with the
> benchmark-loop image, while they are the same with the benchmark one.
> Nonetheless, both the seccomp filter generated do not work.

## Seccomp profile enforcement

From the [slim](https://github.com/slimtoolkit/slim?tab=readme-ov-file#quick-seccomp-example)
documentation, use the generated seccomp profile with the original image or
with the minified image with:

```shell
docker run -it --rm --security-opt seccomp:<SECCOMP_PROFILE> <CONTAINER_IMAGE>
```
