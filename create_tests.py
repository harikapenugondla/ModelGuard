
import pickle

# Test 1: Harmless pickle file
safe_data = {
    "name": "ModelGuard test",
    "message": "This is a harmless test file"
}

with open("safe_test.pkl", "wb") as file:
    pickle.dump(safe_data, file)

# Test 2: Contains a suspicious GLOBAL reference.
# This file is created as raw bytes, never executed.
suspicious_data = b"cos\nsystem\n."

with open("suspicious_test.pkl", "wb") as file:
    file.write(suspicious_data)

print("Two test files created successfully!")
