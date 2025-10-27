#!/bin/bash

sudo mkdir -p /var/run/mysqld
sudo touch /var/run/mysqld/mysqld.sock
sudo chown mysql:mysql -R /var/run/mysqld
