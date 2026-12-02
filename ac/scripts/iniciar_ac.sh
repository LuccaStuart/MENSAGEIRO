#!/bin/bash
set -euo pipefail
/app/scripts/criar_raiz.sh
/app/scripts/criar_intermediaria.sh
/app/scripts/criar_servidor.sh