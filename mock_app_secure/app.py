import logging

# Configure basic logging
logging.basicConfig(level=logging.INFO)

def greet_user(name: str) -> str:
    """Safe greeting function with simple input validation."""
    clean_name = "".join(c for c in name if c.isalnum() or c in " -_")
    return f"Hello, {clean_name}!"

def main():
    user = "SecureFlow User"
    greeting = greet_user(user)
    logging.info(greeting)

if __name__ == "__main__":
    main()
