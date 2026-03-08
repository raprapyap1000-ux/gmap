.PHONY: all build run clean test fmt vet

# Binary name
APP_NAME=gmap

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test
GOGET=$(GOCMD) get
GOFMT=$(GOCMD) fmt
GOVET=$(GOCMD) vet

all: fmt vet build

build: 
	$(GOBUILD) -x -o $(APP_NAME) -v .

run: build
	./$(APP_NAME) -target 127.0.0.1 -ports 80,443 -workers 10

clean: 
	$(GOCLEAN)
	rm -f $(APP_NAME)

test: 
	$(GOTEST) -v ./...

fmt:
	$(GOFMT) ./...

vet:
	$(GOVET) ./...
