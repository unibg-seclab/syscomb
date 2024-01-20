#!/bin/bash

kind create cluster --config=kind-config.yaml --name=tracee --wait=30s

echo -e '[*] Build benchmark-loop image'
docker build -f ../../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../../benchmark
kind load docker-image --name=tracee benchmark-loop:0.1.0
kubectl cluster-info --context kind-tracee > /dev/null

echo -e '\n[*] Run benchmark-loop pod w/o tracee tracing'
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml

echo -e '\n[*] Run benchmark-loop pod w/ tracee tracing'
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm install tracee aqua/tracee -n tracee --create-namespace --set defaultPolicy=false # --set-file traceeConfig=global-config.yaml
echo -e 'Waiting for the deployment of tracee...'
kubectl rollout status -n tracee ds/tracee
kubectl apply -f name-list-syscalls.yaml
echo -e 'Waiting for the tracing policy to take effect...'
sleep 10
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 10
kubectl logs --tail=2 benchmark-loop
echo -e 'Exporting tracee logs...'
kubectl logs ds/tracee -n tracee --limit-bytes=1000000 --since=0 > tracee.log
# Remove first and last line because they are most likely incomplete
sed -i '1d;$d' tracee.log
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml
helm uninstall -n tracee tracee

kind delete cluster --name tracee
