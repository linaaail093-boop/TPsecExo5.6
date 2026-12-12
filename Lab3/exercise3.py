roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {
        "view_courses", "submit_assignment", "view_grades",
        "edit_grades", "manage_users"
    }
}

# Four fictitious users with unique identifiers.
users = {
    "U001": {"name": "Alice", "role": "Student",
             "department": "Medicine", "active": True},
    "U002": {"name": "Bob", "role": "Teacher",
             "department": "Computer Science", "active": True},
    "U003": {"name": "Charlie", "role": "Administrator",
             "department": "Administration", "active": True},
    "U004": {"name": "Dina", "role": "Student",
             "department": "Big Data", "active": True}
}

audit_log = []

def log_action(message):
    audit_log.append(message)

def create_user():
    user_id = input("New unique ID: ").strip()
    if user_id in users:
        print("This ID already exists.")
        return

    name = input("Name: ").strip()
    role = input("Role (Student/Teacher/Administrator): ").strip()
    department = input("Department: ").strip()

    if role not in roles:
        print("Invalid role.")
        return
    if not user_id or not name:
        print("ID and name cannot be empty.")
        return

    users[user_id] = {
        "name": name, "role": role,
        "department": department, "active": True
    }
    log_action(f"Created account {user_id} ({name}), role={role}")
    print("User created successfully.")

def change_role():
    user_id = input("User ID: ").strip()
    if user_id not in users:
        print("Unknown user.")
        return

    new_role = input("New role: ").strip()
    if new_role not in roles:
        print("Invalid role.")
        return

    old_role = users[user_id]["role"]
    users[user_id]["role"] = new_role
    log_action(f"Changed role of {user_id}: {old_role} -> {new_role}")
    print("Role updated.")

def display_permissions():
    user_id = input("User ID: ").strip()
    if user_id not in users:
        print("Unknown user.")
        return

    user = users[user_id]
    print("Name:", user["name"])
    print("Role:", user["role"])
    print("Account active:", user["active"])
    print("Permissions:", sorted(roles[user["role"]]))

def update_information():
    user_id = input("User ID: ").strip()
    if user_id not in users:
        print("Unknown user.")
        return

    department = input("New department: ").strip()
    status = input("Status (active/inactive): ").strip().lower()

    if department:
        users[user_id]["department"] = department
    if status in {"active", "inactive"}:
        users[user_id]["active"] = (status == "active")
    elif status:
        print("Invalid status; status was not changed.")

    log_action(f"Updated information for {user_id}")
    print("Information updated.")

def deactivate_account():
    user_id = input("User ID: ").strip()
    if user_id not in users:
        print("Unknown user.")
        return

    users[user_id]["active"] = False
    log_action(f"Deactivated account {user_id}")
    print("Account deactivated. Access is now denied.")

def display_audit_log():
    print("\n--- AUDIT LOG ---")
    if not audit_log:
        print("No operations recorded yet.")
    for number, entry in enumerate(audit_log, start=1):
        print(f"{number}. {entry}")

def check_access(user_id, permission):
    """Inactive users are denied, even if their role has the permission."""
    if user_id not in users:
        return False
    user = users[user_id]
    return user["active"] and permission in roles[user["role"]]

def show_menu():
    print("""
========== IAM MENU ==========
1. Create a user
2. Assign or change a role
3. Display user permissions
4. Update user information
5. Deactivate an account
6. Display audit log
7. Check access (extra test)
0. Exit
""")

while True:
    show_menu()
    choice = input("Choose an option: ").strip()

    if choice == "1":
        create_user()
    elif choice == "2":
        change_role()
    elif choice == "3":
        display_permissions()
    elif choice == "4":
        update_information()
    elif choice == "5":
        deactivate_account()
    elif choice == "6":
        display_audit_log()
    elif choice == "7":
        user_id = input("User ID: ").strip()
        permission = input("Permission to check: ").strip()
        print("ACCESS GRANTED" if check_access(user_id, permission)
              else "ACCESS DENIED")
    elif choice == "0":
        print("Application closed.")
        break
    else:
        print("Invalid menu choice. Enter a number from 0 to 7.")
