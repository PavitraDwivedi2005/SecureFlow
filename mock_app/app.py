import os
import pickle
import hashlib
import subprocess


# Hardcoded AWS Access Key
AWS_ACCESS_KEY = "AKIAJ9876543210ABCDE"

# High-entropy Database Credentials
DB_CONNECTION_STRING = "mongodb+srv://admin:p@ssw0rd123_extremely_secret_token@cluster0.abc.mongodb.net/db"

def run_command(user_input):
    # Command injection vulnerability
    os.system("echo " + user_input)
    
    # Subprocess execution with shell=True vulnerability
    subprocess.Popen(f"ls {user_input}", shell=True)

def execute_dynamic_code(code_string):
    # Dynamic execution vulnerability
    eval(code_string)
    
    # Exec remote code vulnerability
    exec("print('dangerous exec')")

def load_session(data):
    # Insecure deserialization
    return pickle.loads(data)

def hash_password(password):
    # Weak cryptographic algorithm
    return hashlib.md5(password.encode()).hexdigest()

if __name__ == "__main__":
    run_command("hello")
    execute_dynamic_code("2 + 2")
    hash_password("admin123")
