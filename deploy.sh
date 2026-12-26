#!/bin/bash
set -e
cd ~/netwatch
docker compose up -d --build --force-recreate
docker compose ps
