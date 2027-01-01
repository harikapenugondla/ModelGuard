# ModelGuard – AI Model Security Scanner

## Overview
ModelGuard is an educational security prototype designed to inspect AI model files before loading them.

It performs limited static checks, identifies supported file formats, calculates SHA-256 hashes, and reports suspicious patterns found by its implemented rules.

## Features
- AI model file upload
- File format identification
- SHA-256 hash calculation
- Static inspection of supported Python Pickle files
- Detection of selected suspicious global references
- Risk-level reporting
- JSON scan report download

## Technology Stack
- Python
- Streamlit
- pickletools
- hashlib

## Installation

1. Clone this repository:
   ```bash
   git clone YOUR_GITHUB_REPOSITORY_URL
   cd ModelGuard
   ```

2. Create and activate a virtual environment.

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Run the application:
   ```bash
   streamlit run app.py
   ```

## Limitations
This prototype uses limited heuristic static-analysis rules. It does not prove that a model is safe, detect every malicious payload, or deeply inspect all supported model formats.

A LOW result does not guarantee safety. Files should never be loaded or executed solely because ModelGuard reports LOW.

## Project Status
Educational prototype – under development.