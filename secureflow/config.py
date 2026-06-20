import os
import yaml
import logging

DEFAULT_CONFIG = {
    "gate": {
        "fail_on_critical": True,
        "fail_on_high": True,
        "max_medium_findings": 3,
        "max_low_findings": 10,
        "min_security_score": 80
    },
    "scanners": {
        "sast": {
            "enabled": True,
            "exclude_paths": ["venv", ".git", "tests", "dist", "build"]
        },
        "dependency": {
            "enabled": True
        },
        "secrets": {
            "enabled": True,
            "patterns": []
        },
        "container": {
            "enabled": True
        }
    }
}

def load_config(config_path=None):
    """Load configuration from a YAML file or use the defaults."""
    if not config_path:
        # Search in the current working directory first, then root folder
        possible_paths = [
            os.path.join(os.getcwd(), "secureflow.yaml"),
            os.path.join(os.getcwd(), "secureflow.yml"),
        ]
        for p in possible_paths:
            if os.path.exists(p):
                config_path = p
                break
                
    if not config_path or not os.path.exists(config_path):
        logging.info("Config: Configuration file not found. Using default policies.")
        return DEFAULT_CONFIG

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            user_config = yaml.safe_load(f)
            
        # Perform a deep merge with default configuration
        merged = DEFAULT_CONFIG.copy()
        
        if user_config:
            if "gate" in user_config and user_config["gate"]:
                merged["gate"].update(user_config["gate"])
            if "scanners" in user_config and user_config["scanners"]:
                for scanner, options in user_config["scanners"].items():
                    if scanner in merged["scanners"] and options:
                        merged["scanners"][scanner].update(options)
                        
        logging.info(f"Config: Successfully loaded policies from {config_path}")
        return merged
    except Exception as e:
        logging.error(f"Config: Error parsing {config_path} ({e}). Using default policies.")
        return DEFAULT_CONFIG
