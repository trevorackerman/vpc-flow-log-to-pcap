BINARY := bin/vpc-flow-log-to-pcap
PKG := ./

.PHONY: all build clean

all: build

build:
	@mkdir -p $(dir $(BINARY))
	@echo "Building $(BINARY)..."
	@go build -o $(BINARY) $(PKG)

clean:
	@echo "Cleaning..."
	@rm -f $(BINARY)
