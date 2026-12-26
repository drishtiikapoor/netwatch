#!/bin/bash
set -e
cd ~/netwatch
git pull
docker compose up -d --force-recreate
docker compose ps
