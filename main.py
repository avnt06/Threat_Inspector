from banner import banner
from api import fetch
from display import display_cve

print(banner)
while True:
    keyword = input("Enter the keyword for search: ").strip()
    if keyword:
        break
    print("Error: Keyword cannot be empty. Try again.")
while True:
    try:
        need = int(input("Enter a number greater than zero: "))
        if need <= 0:
            print("Error: The number must be greater than zero. Try again.")
            continue
        break 
        
    except ValueError:
        print("Error: Invalid input. Please enter a valid integer.")
data = fetch(keyword, need)
if data is None:
    exit()

vulnerabilities = data.get("vulnerabilities") or []
if data.get("totalResults", 0) == 0 or not vulnerabilities:
    print("\n[-] No vulnerabilities found.")
    exit()


#csize = len(data["vulnerabilities"])
for vulnerability in vulnerabilities:
    cve = vulnerability.get("cve")
    if cve:
        display_cve(cve)