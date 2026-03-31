CC      = gcc
CFLAGS  = -O3 -Wall -Wextra -std=c11 -I header

SRC_DIR = src
OBJ_DIR = obj

SRCS    = $(wildcard $(SRC_DIR)/*.c)
OBJ     = $(patsubst $(SRC_DIR)/%.c, $(OBJ_DIR)/%.o, $(SRCS))

all: eirn

eirn: $(OBJ)
	$(CC) $(CFLAGS) -o eirn $(OBJ)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

clean:
	rm -rf $(OBJ_DIR) eirn

.PHONY: all clean
