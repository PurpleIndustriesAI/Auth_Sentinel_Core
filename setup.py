import re

from setuptools import find_packages, setup

VERSION = re.search(r'__version__ = "([^"]+)"', open("auth_sentinel/__init__.py", encoding="utf-8").read()).group(1)

setup(
    name="auth-sentinel",
    version=VERSION,
    description="Cross-platform Windows Hello, UAC elevation, and privilege approval watchdog",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    author="PurpleIndustriesAI",
    author_email="329276754+PurpleIndustriesAI@users.noreply.github.com",
    url="https://github.com/PurpleIndustriesAI/Auth_Sentinel_Core",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "psutil>=5.9.0",
        "pystray>=0.19.0",
        "pillow>=10.0.0",
    ],
    entry_points={
        "console_scripts": [
            "auth-sentinel=auth_sentinel.app:main",
            "auth-sentinel-crew=auth_sentinel.crew:main",
            "auth-sentinel-mcp=auth_sentinel.mcp_server:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: Microsoft :: Windows",
        "Operating System :: POSIX :: Linux",
        "Operating System :: MacOS",
    ],
    python_requires=">=3.10",
)
