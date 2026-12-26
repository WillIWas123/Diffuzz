from setuptools import setup, find_packages

with open("README.md", "r") as f:
    LONG_DESCRIPTION = f.read()

VERSION = "4.1.1"
DESCRIPTION = "Web fuzzer finding differences based on response diffing"

setup(
    name="Diffuzz",
    version=VERSION,
    author="William Kristoffersen",
    author_email="william.kristof@gmail.com",
    description=DESCRIPTION,
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/markdown",
    packages=find_packages(exclude=["tests", "tests.*"]),
    package_data={"diffuzz": ["wordlists/*.txt"]},
    install_requires=["requests", "httpdiff>=5.0.1,<6", "httpinsert>=5.0.0,<6"],
    python_requires=">=3.9",
    classifiers=[],
    scripts=["diffuzz/diffuzz"],
)
