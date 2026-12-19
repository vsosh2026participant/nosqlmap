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
    cd modules && cargo build --profile release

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
