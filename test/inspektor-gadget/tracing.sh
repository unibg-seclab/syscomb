#!/bin/bash

kind create cluster --config=kind-config.yaml --name=ig --wait=30s

echo -e '\n[*] Build benchmark-loop image'
docker build -f ../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../benchmark
kind load docker-image --name=ig benchmark-loop:0.1.0
kubectl cluster-info --context kind-ig > /dev/null

echo -e '\n[*] Run benchmark-loop pod w/o inspektor-gadget tracing'
kubectl apply -f ../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../benchmark/unconfined-benchmark-loop.yaml

echo -e '\n[*] Run benchmark-loop pod w/ inspektor-gadget tracing'
kubectl gadget deploy
kubectl gadget advise seccomp-profile start -p benchmark-loop > ig.token
kubectl apply -f ../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 10
kubectl logs --tail=2 benchmark-loop
echo -e '\n[*] Seccomp profile'
kubectl gadget advise seccomp-profile stop $(cat ig.token)
kubectl delete -f ../../benchmark/unconfined-benchmark-loop.yaml
# kubectl gadget undeploy

kind delete cluster --name ig
