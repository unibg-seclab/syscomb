#!/bin/bash

kind create cluster --config=kind-config.yaml --name=falco --wait=30s

echo -e '\n[*] Build benchmark image'
docker build -f ../../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../../benchmark
kind load docker-image --name=falco benchmark-loop:0.1.0
kubectl cluster-info --context kind-falco > /dev/null

echo -e '\n[*] Run benchmark pod w/o falco tracing'
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml

echo -e '\n[*] Run benchmark job w/ falco tracing'
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm install falco falcosecurity/falco -n falco --create-namespace \
    -f custom-rules.yaml --set driver.kind=modern-bpf \
    --set falco.rules_file='/etc/falco/rules.d' --set tty=true
echo -e 'Waiting for the deployment of falco...'
kubectl rollout status -n falco ds/falco
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark...'
sleep 10
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml
helm uninstall -n falco falco

kind delete cluster --name=falco
