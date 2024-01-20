#!/bin/bash

kind create cluster --config=kind-config.yaml --name=ig --wait=30s

echo -e '\n[*] Build benchmark image'
docker build -t benchmark:0.1.0 ../../benchmark
kind load docker-image --name=ig benchmark:0.1.0
kubectl cluster-info --context kind-ig > /dev/null

# Run benchmark job without inspektor-gadget tracing
echo -e '\n[*] Run benchmark job w/o inspektor-gadget tracing'
kubectl apply -f ../../benchmark/unconfined-benchmark.yaml
echo -e 'Waiting for benchmark...'
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=30s pods/benchmark
kubectl logs benchmark
kubectl delete -f ../../benchmark/unconfined-benchmark.yaml

# Run benchmark job with inspektor-gadget tracing
echo -e '\n[*] Run benchmark job w/ inspektor-gadget tracing'
kubectl gadget deploy
kubectl gadget advise seccomp-profile start -p benchmark > ig.token
kubectl apply -f ../../benchmark/unconfined-benchmark.yaml
echo -e 'Waiting for benchmark...'
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=30s pods/benchmark
kubectl gadget advise seccomp-profile stop $(cat ig.token)
kubectl logs benchmark
kubectl delete -f ../../benchmark/unconfined-benchmark.yaml
# kubectl gadget undeploy

kind delete cluster --name ig

