import requests
import sys
import json
from datetime import datetime

class IndustryManagementAPITester:
    def __init__(self, base_url="https://festive-stock.preview.emergentagent.com"):
        self.base_url = base_url
        self.api_url = f"{base_url}/api"
        self.token = None
        self.tests_run = 0
        self.tests_passed = 0
        self.created_resources = {
            'products': [],
            'laborers': [],
            'assignments': [],
            'orders': []
        }

    def run_test(self, name, method, endpoint, expected_status, data=None, headers=None):
        """Run a single API test"""
        url = f"{self.api_url}/{endpoint}"
        test_headers = {'Content-Type': 'application/json'}
        
        if self.token:
            test_headers['Authorization'] = f'Bearer {self.token}'
        
        if headers:
            test_headers.update(headers)

        self.tests_run += 1
        print(f"\n🔍 Testing {name}...")
        print(f"   URL: {url}")
        
        try:
            if method == 'GET':
                response = requests.get(url, headers=test_headers, timeout=10)
            elif method == 'POST':
                response = requests.post(url, json=data, headers=test_headers, timeout=10)
            elif method == 'PUT':
                response = requests.put(url, json=data, headers=test_headers, timeout=10)
            elif method == 'DELETE':
                response = requests.delete(url, headers=test_headers, timeout=10)

            success = response.status_code == expected_status
            if success:
                self.tests_passed += 1
                print(f"✅ Passed - Status: {response.status_code}")
                try:
                    response_data = response.json()
                    if isinstance(response_data, dict) and len(str(response_data)) < 500:
                        print(f"   Response: {response_data}")
                    elif isinstance(response_data, list):
                        print(f"   Response: List with {len(response_data)} items")
                    return True, response_data
                except:
                    return True, {}
            else:
                print(f"❌ Failed - Expected {expected_status}, got {response.status_code}")
                try:
                    error_data = response.json()
                    print(f"   Error: {error_data}")
                except:
                    print(f"   Error: {response.text}")
                return False, {}

        except Exception as e:
            print(f"❌ Failed - Error: {str(e)}")
            return False, {}

    def test_login(self, username, password):
        """Test login and get token"""
        print(f"\n🔐 Testing login for user: {username}")
        success, response = self.run_test(
            f"Login as {username}",
            "POST",
            "auth/login",
            200,
            data={"username": username, "password": password}
        )
        if success and 'access_token' in response:
            self.token = response['access_token']
            print(f"✅ Login successful, token obtained")
            return True, response.get('user', {})
        return False, {}

    def test_dashboard_stats(self):
        """Test dashboard statistics"""
        success, response = self.run_test(
            "Dashboard Stats",
            "GET",
            "dashboard/stats",
            200
        )
        return success, response

    def test_create_product(self, code, name, product_type, rate, material):
        """Create a product"""
        success, response = self.run_test(
            f"Create Product {code}",
            "POST",
            "products",
            200,
            data={
                "code": code,
                "name": name,
                "type": product_type,
                "per_piece_rate": rate,
                "raw_material_per_piece": material
            }
        )
        if success and 'id' in response:
            self.created_resources['products'].append(response['id'])
        return success, response

    def test_get_products(self):
        """Get all products"""
        success, response = self.run_test(
            "Get All Products",
            "GET",
            "products",
            200
        )
        return success, response

    def test_get_stock(self):
        """Get stock overview"""
        success, response = self.run_test(
            "Get Stock Overview",
            "GET",
            "stock",
            200
        )
        return success, response

    def test_update_stock(self, product_id, ready_qty=None, prep_qty=None):
        """Update stock levels"""
        update_data = {"product_id": product_id}
        if ready_qty is not None:
            update_data["ready_quantity"] = ready_qty
        if prep_qty is not None:
            update_data["preparation_quantity"] = prep_qty
            
        success, response = self.run_test(
            f"Update Stock for Product {product_id}",
            "PUT",
            "stock",
            200,
            data=update_data
        )
        return success, response

    def test_create_laborer(self, name, contact, address):
        """Create a laborer"""
        success, response = self.run_test(
            f"Create Laborer {name}",
            "POST",
            "laborers",
            200,
            data={
                "name": name,
                "contact": contact,
                "address": address
            }
        )
        if success and 'id' in response:
            self.created_resources['laborers'].append(response['id'])
        return success, response

    def test_get_laborers(self):
        """Get all laborers"""
        success, response = self.run_test(
            "Get All Laborers",
            "GET",
            "laborers",
            200
        )
        return success, response

    def test_create_assignment(self, laborer_id, product_id, material_weight, pieces_expected):
        """Create labor assignment"""
        success, response = self.run_test(
            f"Create Assignment",
            "POST",
            "labor-assignments",
            200,
            data={
                "laborer_id": laborer_id,
                "product_id": product_id,
                "material_weight_given": material_weight,
                "pieces_expected": pieces_expected
            }
        )
        if success and 'id' in response:
            self.created_resources['assignments'].append(response['id'])
        return success, response

    def test_get_assignments(self):
        """Get all labor assignments"""
        success, response = self.run_test(
            "Get All Labor Assignments",
            "GET",
            "labor-assignments",
            200
        )
        return success, response

    def test_update_assignment(self, assignment_id, pieces_completed=None, payment_made=None):
        """Update labor assignment"""
        update_data = {}
        if pieces_completed is not None:
            update_data["pieces_completed"] = pieces_completed
        if payment_made is not None:
            update_data["payment_made"] = payment_made
            
        success, response = self.run_test(
            f"Update Assignment {assignment_id}",
            "PUT",
            f"labor-assignments/{assignment_id}",
            200,
            data=update_data
        )
        return success, response

    def test_create_order(self, company_name, product_id, quantity):
        """Create an order"""
        success, response = self.run_test(
            f"Create Order for {company_name}",
            "POST",
            "orders",
            200,
            data={
                "company_name": company_name,
                "product_id": product_id,
                "quantity": quantity
            }
        )
        if success and 'id' in response:
            self.created_resources['orders'].append(response['id'])
        return success, response

    def test_get_orders(self):
        """Get all orders"""
        success, response = self.run_test(
            "Get All Orders",
            "GET",
            "orders",
            200
        )
        return success, response

def main():
    print("🚀 Starting Industry Management System API Tests")
    print("=" * 60)
    
    tester = IndustryManagementAPITester()
    
    # Test 1: Login with admin credentials
    print("\n📋 PHASE 1: Authentication Testing")
    login_success, user_data = tester.test_login("admin", "admin123")
    if not login_success:
        print("❌ Admin login failed, stopping tests")
        return 1
    
    # Test 2: Dashboard stats
    print("\n📋 PHASE 2: Dashboard Testing")
    tester.test_dashboard_stats()
    
    # Test 3: Products CRUD
    print("\n📋 PHASE 3: Products Testing")
    tester.test_get_products()
    
    # Create a test product
    product_success, product_data = tester.test_create_product(
        "TEST-001", 
        "Test Toran", 
        "toran", 
        15.50, 
        25.0
    )
    
    # Test 4: Stock Management
    print("\n📋 PHASE 4: Stock Management Testing")
    tester.test_get_stock()
    
    # Update stock if we have a product
    if product_success and 'id' in product_data:
        tester.test_update_stock(product_data['id'], ready_qty=10, prep_qty=5)
    
    # Test 5: Labor Management
    print("\n📋 PHASE 5: Labor Management Testing")
    tester.test_get_laborers()
    
    # Create a test laborer
    laborer_success, laborer_data = tester.test_create_laborer(
        "Test Worker",
        "9876543210",
        "Test Address, Test City"
    )
    
    # Test 6: Labor Assignments
    print("\n📋 PHASE 6: Labor Assignments Testing")
    tester.test_get_assignments()
    
    # Create assignment if we have both laborer and product
    assignment_success, assignment_data = False, {}
    if (laborer_success and 'id' in laborer_data and 
        product_success and 'id' in product_data):
        assignment_success, assignment_data = tester.test_create_assignment(
            laborer_data['id'],
            product_data['id'],
            100.0,  # material weight
            4       # pieces expected
        )
        
        # Update assignment progress
        if assignment_success and 'id' in assignment_data:
            tester.test_update_assignment(
                assignment_data['id'],
                pieces_completed=2,
                payment_made=31.0  # 2 pieces * 15.50 rate
            )
    
    # Test 7: Orders Management
    print("\n📋 PHASE 7: Orders Management Testing")
    tester.test_get_orders()
    
    # Create test order
    if product_success and 'id' in product_data:
        tester.test_create_order(
            "Test Company Ltd",
            product_data['id'],
            50
        )
    
    # Test 8: Manager login
    print("\n📋 PHASE 8: Manager Authentication Testing")
    tester.test_login("manager", "manager123")
    
    # Final Results
    print("\n" + "=" * 60)
    print("📊 FINAL TEST RESULTS")
    print("=" * 60)
    print(f"✅ Tests Passed: {tester.tests_passed}")
    print(f"❌ Tests Failed: {tester.tests_run - tester.tests_passed}")
    print(f"📈 Total Tests: {tester.tests_run}")
    print(f"🎯 Success Rate: {(tester.tests_passed/tester.tests_run)*100:.1f}%")
    
    if tester.created_resources['products']:
        print(f"🏭 Created Products: {len(tester.created_resources['products'])}")
    if tester.created_resources['laborers']:
        print(f"👷 Created Laborers: {len(tester.created_resources['laborers'])}")
    if tester.created_resources['assignments']:
        print(f"📋 Created Assignments: {len(tester.created_resources['assignments'])}")
    if tester.created_resources['orders']:
        print(f"📦 Created Orders: {len(tester.created_resources['orders'])}")
    
    return 0 if tester.tests_passed == tester.tests_run else 1

if __name__ == "__main__":
    sys.exit(main())