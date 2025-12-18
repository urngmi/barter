.PHONY: build clean demo test

# Build the wallet binary
build:
	go build -o wallet main.go

# Clean build artifacts
clean:
	rm -f wallet
	rm -rf wallets/

# Run a quick demo with alice and bob
demo: build
	@echo "Starting demo - run 'make alice' and 'make bob' in separate terminals"

# Start alice wallet (for demo)
alice: build
	./wallet --wallet alice

# Start bob wallet (for demo)
bob: build
	./wallet --wallet bob

# Run tests
test:
	go test ./...

# Format code
fmt:
	go fmt ./...

# Check for common issues
vet:
	go vet ./...