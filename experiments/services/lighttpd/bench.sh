#!/bin/bash

wrk -t12 -c400 -d15s "http://localhost:3334/index.html"
