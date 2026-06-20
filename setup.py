from setuptools import setup, find_packages

setup(
    name="secureflow",
    version="0.1.0",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "bandit>=1.7.5",
        "pip-audit>=2.6.0",
        "pyyaml>=6.0",
        "jinja2>=3.1.2",
        "requests>=2.31.0",
    ],
    entry_points={
        "console_scripts": [
            "secureflow=secureflow.cli:main",
        ],
    },
)
