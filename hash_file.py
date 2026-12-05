import hashlib
import os
import shutil

script_dir = os.path.dirname(os.path.abspath(__file__))
folder_path = os.path.join(script_dir, "SAMPLE FILES")
malware_file = os.path.join(script_dir, "malware_hashes.txt")
quarantine_path = os.path.join(script_dir, "QUARANTINE")
log_file = os.path.join(script_dir, "scan_log.txt")

files_scanned = 0
safe_files = 0
malicious_files = 0

def scan_file(file_path):
    with open (file_path,"rb") as file :
        file_data = file.read()
    hash_value = hashlib.sha256(file_data).hexdigest()
    print("\nScanning:", os.path.basename(file_path))
    print("SHA-256 Hash:")
    print(hash_value)
    print("Checking for malware ")

    found = False
    with open(malware_file, "r") as db:
        for line in db :
            line =line.strip()
            if hash_value == line :
                print("Malware Detected")
                shutil.move(file_path, quarantine_path)
                print("The File has been Quarantined")
                with open(log_file, "a") as log:
                    log.write(f"{os.path.basename(file_path)} --> Malware Detected\n")
               
                found = True
                return "Malware"
                
    if not found :
        print ("File is safe")
        with open(log_file, "a") as log:
            log.write(f"{os.path.basename(file_path)} --> Malware not Detected\n")
            return "Safe"

for file in os.listdir(folder_path):
    file_path = os.path.join(folder_path, file)

    result = scan_file(file_path)
    files_scanned = files_scanned + 1
    if result == "Safe":
        safe_files = safe_files + 1
    elif result == "Malware":
        malicious_files = malicious_files + 1

print("\nANTIVIRUS SCAN SUMMARY ")
print("Total Files Scanned :", files_scanned)
print("Safe Files          :", safe_files)
print("Malicious Files     :", malicious_files)

