build-all: build-modules
    cargo build --release

up-all:
    python3 scripts/setup_ports.py
    python3 scripts/generate_test_configs.py
    python3 scripts/manage_services.py up

down-all:
    python3 scripts/manage_services.py down

run-all-tests: build-all up-all
    python3 scripts/run_tests.py
    python3 scripts/manage_services.py down

build-modules:
    cd modules && cargo build --profile bundle
    mkdir -p ~/.config/nosqlmap/modules/http-analyzer
    mkdir -p ~/.config/nosqlmap/modules/mongodb-explorer
    mkdir -p ~/.config/nosqlmap/modules/redis-explorer
    mkdir -p ~/.config/nosqlmap/modules/cassandra-explorer
    mkdir -p ~/.config/nosqlmap/modules/elasticsearch-explorer
    cp modules/target/wasm32-wasip2/bundle/http_analyzer.wasm ~/.config/nosqlmap/modules/http-analyzer/module.wasm
    cp modules/target/nosqlmap-module/http-analyzer/manifest.toml ~/.config/nosqlmap/modules/http-analyzer/manifest.toml
    cp modules/target/wasm32-wasip2/bundle/mongodb_explorer.wasm ~/.config/nosqlmap/modules/mongodb-explorer/module.wasm
    cp modules/target/nosqlmap-module/mongodb-explorer/manifest.toml ~/.config/nosqlmap/modules/mongodb-explorer/manifest.toml
    cp modules/target/wasm32-wasip2/bundle/redis_explorer.wasm ~/.config/nosqlmap/modules/redis-explorer/module.wasm
    cp modules/target/nosqlmap-module/redis-explorer/manifest.toml ~/.config/nosqlmap/modules/redis-explorer/manifest.toml
    cp modules/target/wasm32-wasip2/bundle/cassandra_explorer.wasm ~/.config/nosqlmap/modules/cassandra-explorer/module.wasm
    cp modules/target/nosqlmap-module/cassandra-explorer/manifest.toml ~/.config/nosqlmap/modules/cassandra-explorer/manifest.toml
    cp modules/target/wasm32-wasip2/bundle/elasticsearch_explorer.wasm ~/.config/nosqlmap/modules/elasticsearch-explorer/module.wasm
    cp modules/target/nosqlmap-module/elasticsearch-explorer/manifest.toml ~/.config/nosqlmap/modules/elasticsearch-explorer/manifest.toml

clean-config:
    rm -rf ~/.config/nosqlmap/modules/*

test:
    python3 scripts/run_tests.py

analyze:
    python3 scripts/analyze_results.py

gen-services:
    python3 scripts/generate_services.py
    python3 scripts/generate_redis_services.py
    python3 scripts/generate_elasticsearch_services.py
    python3 scripts/generate_cassandra_services.py

manage-up:
    python3 scripts/manage_services.py up

manage-down:
    python3 scripts/manage_services.py down

manage-build:
    python3 scripts/manage_services.py build

setup-env:
    python3 scripts/setup_ports.py
    python3 scripts/generate_test_configs.py
