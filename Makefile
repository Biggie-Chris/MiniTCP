CXX := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -pedantic

APP := tun_alloc
TEST := tcp_protocol_tests

APP_SRCS := tun_alloc.cpp tcp_protocol.cpp
TEST_SRCS := tcp_protocol_tests.cpp tcp_protocol.cpp

.PHONY: all test run clean

all: $(APP) $(TEST)

$(APP): $(APP_SRCS) tcp_protocol.h
	$(CXX) $(CXXFLAGS) $(APP_SRCS) -o $(APP)

$(TEST): $(TEST_SRCS) tcp_protocol.h
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) -o $(TEST)

test: $(TEST)
	./$(TEST)

run: $(APP)
	sudo ./$(APP)

clean:
	rm -f $(APP) $(TEST)
