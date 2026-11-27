ifeq ($(OS),Windows_NT)
HOST_TEST = pwsh -NoProfile -File ../scripts/test-windows.ps1
else
HOST_TEST = go test
endif

lint:
	GOOS=darwin golangci-lint run ./...
	GOOS=linux golangci-lint run ./...

test:
	$(HOST_TEST) -p 1 -v ./...

benchmark:
	$(HOST_TEST) -benchmem -run=^$$ -bench .
