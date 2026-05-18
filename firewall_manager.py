import os
import subprocess
from dotenv import load_dotenv

# Load our environment thresholds and identities
load_dotenv()
HOME_IP = os.getenv("HOME_IP")
NET_INTERFACE = os.getenv("NET_INTERFACE")

class SentryFirewall:
    def __init__(self):
        """Initializes the firewall controller and validates whitelists."""
        self.whitelist = {HOME_IP, "127.0.0.1"}
        print(f"[*] SentryFirewall Initialized. Active Whitelist: {self.whitelist}")

    def block_ip(self, ip):
        """
        Inserts a high-priority drop rule at the top of the UFW stack.
        """
        # Safety Checkpoint: Never lock out yourself or local services
        if ip in self.whitelist:
            print(f"[!] SYSTEM SAFETY ALERT: Attempted block on whitelisted IP {ip} was aborted.")
            return False

        print(f"[+] EXECUTING PERIMETER DROP: Target IP -> {ip}")
        
        try:
            # We use 'insert 1' to force this rule to the absolute top of the UFW stack
            # This bypasses any 'Allow 80/443' rules down below
            cmd = ["sudo", "ufw", "insert", "1", "deny", "from", ip, "to", "any"]
            
            # Execute the command securely without opening a raw shell
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            
            print(f"[✓] UFW Rule Applied Successfully for {ip}")
            return True
            
        except subprocess.CalledProcessError as e:
            print(f"[X] CRITICAL FIREWALL ERROR: Failed to execute UFW command. Details: {e.stderr.strip()}")
            return False

if __name__ == "__main__":
    # Test Block to dry-run the logic
    print("--- Testing Firewall Controller ---")
    firewall = SentryFirewall()
    
    # Test 1: Whitelist Safety Test
    print("\nExecuting Test 1: Whitelist Protection...")
    firewall.block_ip(HOME_IP)
    
    # Test 2: Fake Attacker Drop Test
    fake_attacker = "198.51.100.42"
    print(f"\nExecuting Test 2: Simulating drop on dummy IP {fake_attacker}...")
    firewall.block_ip(fake_attacker)
