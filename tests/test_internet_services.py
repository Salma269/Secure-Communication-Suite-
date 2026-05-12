import os
import unittest
from secure_suite.internet_services import SecureCommunicationSuite

class TestInternetServices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store_path = "test_store.json"
        cls.users_path = "test_users.json"
        
        # Cleanup previous runs if any
        if os.path.exists(cls.store_path):
            os.remove(cls.store_path)
        if os.path.exists(cls.users_path):
            os.remove(cls.users_path)
            
        cls.suite = SecureCommunicationSuite(cls.store_path, "mypassword", cls.users_path)

    @classmethod
    def tearDownClass(cls):
        # Cleanup after tests
        if os.path.exists(cls.store_path):
            os.remove(cls.store_path)
        if os.path.exists(cls.users_path):
            os.remove(cls.users_path)

    def test_01_user_setup(self):
        print("Setting up Alice...")
        self.suite.setup_user("alice", "StrongP@ss1!")
        print("Setting up Bob...")
        self.suite.setup_user("bob", "StrongP@ss1!")
        
        self.assertIsNotNone(self.suite.get_user_public_key("alice"))
        self.assertIsNotNone(self.suite.get_user_public_key("bob"))

    def test_02_login_and_token(self):
        print("Alice logging in...")
        alice_token = self.suite.login("alice", "StrongP@ss1!")
        self.assertTrue(isinstance(alice_token, str))
        self.assertGreater(len(alice_token), 0)
        print(f"Alice token: {alice_token[:20]}...")
        
        # Test logout
        self.suite.logout(alice_token)

    def test_03_secure_messaging(self):
        alice_pub = self.suite.get_user_public_key("alice")
        bob_pub = self.suite.get_user_public_key("bob")
        
        plaintext = b"Hello Alice, this is a secret!"
        print("Bob sending secure message to Alice...")
        msg = self.suite.send_secure_message("bob", "alice", plaintext, alice_pub)
        
        print("Alice receiving secure message...")
        alice_priv = self.suite.get_user_private_key("alice")
        received = self.suite.receive_secure_message(msg, bob_pub, alice_priv)
        
        self.assertEqual(received['body'], plaintext)
        self.assertEqual(received['from'], "bob")
        print(f"Decrypted body: {received['body']}")

    def test_04_system_status(self):
        status = self.suite.system_status()
        self.assertIn("keystore_keys", status)
        self.assertIn("modules_loaded", status)
        print("System Status:")
        print(status)

if __name__ == "__main__":
    unittest.main()
