from setuptools import setup, find_packages

setup(
    name="nullbyte",
    version="1.0.0",
    author="iyadk",
    author_email="iyadkira@gmail.com",
    description="A command-line security log analyzer for threat detection and reporting",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/Sunless-LFL/nullbyte",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "rich>=13.7.0",
        "click>=8.1.7",
        "pandas>=2.1.0",
        "matplotlib>=3.8.0",
        "plotext>=5.2.8",
        "requests>=2.31.0",
        "pyyaml>=6.0.1",
        "python-dateutil>=2.8.2",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "nullbyte=nullbyte.cli:cli",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: System :: Logging",
        "Environment :: Console",
    ],
)
