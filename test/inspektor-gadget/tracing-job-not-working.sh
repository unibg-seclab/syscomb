#!/bin/bash

kind create cluster --config=kind-config.yaml --name=ig --wait=30s

echo -e '\n[*] Build benchmark image'
docker build -t benchmark:0.1.0 ../../benchmark
kind load docker-image --name=ig benchmark:0.1.0
kubectl cluster-info --context kind-ig > /dev/null

# Run benchmark job without inspektor-gadget tracing
echo -e '\n[*] Run benchmark job w/o inspektor-gadget tracing'
kubectl apply -f ../../benchmark/unconfined-benchmark-job.yaml
echo -e 'Waiting for benchmark...'
kubectl wait --for=condition=complete --timeout=30s job/benchmark
POD=$(kubectl get pods --selector job-name=benchmark -o jsonpath='{.items[0].metadata.name}')
kubectl logs $POD
kubectl delete -f ../../benchmark/unconfined-benchmark-job.yaml

# Run benchmark job with inspektor-gadget tracing
echo -e '\n[*] Run benchmark job w/ inspektor-gadget tracing'
kubectl gadget deploy
kubectl gadget advise seccomp-profile start -p benchmark > ig.token
kubectl apply -f ../../benchmark/unconfined-benchmark-job.yaml
echo -e 'Waiting for benchmark...'
kubectl wait --for=condition=complete --timeout=30s job/benchmark
kubectl gadget advise seccomp-profile stop $(cat ig.token)
POD=$(kubectl get pods --selector job-name=benchmark -o jsonpath='{.items[0].metadata.name}')
kubectl logs $POD
kubectl delete -f ../../benchmark/unconfined-benchmark-job.yaml
# kubectl gadget undeploy

kind delete cluster --name ig

