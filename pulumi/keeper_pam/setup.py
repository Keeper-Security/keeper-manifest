from setuptools import find_packages, setup

setup(
    name="pulumi_keeper_pam",
    version="0.1.0",
    description="Pulumi provider for Keeper PAM (backed by Keeper Manifest)",
    packages=find_packages(),
    install_requires=["pulumi>=3.0.0"],
    python_requires=">=3.11",
)
