
import hashlib
import pickletools
import os

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

SUSPICIOUS_REFERENCES = [
    "os.system",
    "subprocess.Popen",
    "builtins.eval",
    "builtins.exec",
    "posix.system",
    "nt.system",
]


def identify_format(filename):
    extension = os.path.splitext(filename)[1].lower()

    formats = {
        ".pkl": "Python Pickle",
        ".pickle": "Python Pickle",
        ".pt": "PyTorch model/checkpoint",
        ".pth": "PyTorch model/checkpoint",
        ".safetensors": "Safetensors",
        ".onnx": "ONNX model",
    }

    return formats.get(extension, "Unknown / unsupported")


def scan_file(filename, file_bytes):
    file_hash = hashlib.sha256(file_bytes).hexdigest()
    file_format = identify_format(filename)

    report = {
        "filename": filename,
        "format": file_format,
        "sha256": file_hash,
        "scan_status": "metadata_only",
        "risk_level": "UNVERIFIED",
        "findings": [],
        "limitations": []
    }

    if len(file_bytes) > MAX_FILE_SIZE:
        report["findings"].append(
            "File exceeds the 50 MB prototype scanning limit."
        )
        report["limitations"].append(
            "Deep inspection was not performed."
        )
        return report

    if file_format != "Python Pickle":
        report["limitations"].append(
            "Deep static inspection is currently supported only for pickle files."
        )
        return report

    try:
        suspicious_found = []

        # Parse pickle instructions without executing the pickle.
        for opcode, argument, position in pickletools.genops(file_bytes):
            if opcode.name == "GLOBAL" and isinstance(argument, str):
                reference = argument.replace(" ", ".")

                for suspicious in SUSPICIOUS_REFERENCES:
                    if suspicious in reference:
                        suspicious_found.append({
                            "reference": reference,
                            "position": position,
                            "rule": "SUSPICIOUS_GLOBAL_REFERENCE"
                        })

        report["scan_status"] = "parsed"

        if suspicious_found:
            report["risk_level"] = "HIGH"
            report["findings"] = suspicious_found
        else:
            report["risk_level"] = "LOW"
            report["findings"] = []

        report["limitations"].append(
            "This prototype uses limited heuristic rules. "
            "It does not prove that a model is safe."
        )

    except Exception as error:
        report["scan_status"] = "parse_error"
        report["risk_level"] = "UNVERIFIED"
        report["findings"].append(
            "The pickle structure could not be parsed."
        )
        report["limitations"].append(str(error))

    return report
