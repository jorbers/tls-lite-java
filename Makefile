# Variables
SRC_DIR = src
OUT_DIR = out
CLIENT_CLASS = src.Client
SERVER_CLASS = src.Server

# Create out/ directory if it doesn't exist
$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# Compile Client.java, Server.java, and all Util
compile: $(OUT_DIR)
	javac -d $(OUT_DIR) $(SRC_DIR)/Client.java $(SRC_DIR)/Server.java $(SRC_DIR)/utils/*.java



# Run Client.java
client: compile
	java -cp $(OUT_DIR) $(CLIENT_CLASS)

# Run Server.java
server: compile
	java -cp $(OUT_DIR) $(SERVER_CLASS)

# Clean class files (removes the output directory)
clean:
	rm -rf $(OUT_DIR)

# Default target: compile
all: compile
