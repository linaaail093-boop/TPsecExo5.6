users = ["Alice", "Bob", "Charlie"]

# Each resource stores its owner and the permissions granted to users.
resources = {
    "grades.txt": {
        "owner": "Alice",
        "permissions": {"Alice": {"read", "write"}}
    }
}

def grant_access(owner, resource, user, permission):
    """Only the resource owner can grant read/write permission."""
    if resource not in resources or user not in users:
        return False
    if resources[resource]["owner"] != owner:
        return False
    if permission not in {"read", "write"}:
        return False

    resources[resource]["permissions"].setdefault(user, set()).add(permission)
    return True

def check_dac_access(user, resource, permission):
    """Return True if the requested permission was granted."""
    if resource not in resources:
        return False
    return permission in resources[resource]["permissions"].get(user, set())


print("========== PART A: DAC ==========")
print("Bob can read before grant:", check_dac_access("Bob", "grades.txt", "read"))
print("Alice grants Bob read:", grant_access("Alice", "grades.txt", "Bob", "read"))
print("Bob can read after grant:", check_dac_access("Bob", "grades.txt", "read"))
print("Charlie can write:", check_dac_access("Charlie", "grades.txt", "write"))


# -------------------- PART B: RBAC --------------------

roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {
        "view_courses", "submit_assignment", "view_grades",
        "edit_grades", "manage_users"
    }
}

user_roles = {
    "Alice": "Administrator",
    "Bob": "Student",
    "Charlie": "Teacher"
}

def check_rbac_access(user, permission):
    """A user receives permissions through their assigned role."""
    role = user_roles.get(user)
    return role is not None and permission in roles.get(role, set())


print("\n========== PART B: RBAC ==========")
print("Can Student Bob edit grades?",
      check_rbac_access("Bob", "edit_grades"))
print("Can Teacher Charlie view grades?",
      check_rbac_access("Charlie", "view_grades"))


# -------------------- PART C1: MAC --------------------

# Higher number = higher classification / clearance.
security_levels = {"Public": 1, "Confidential": 2, "Restricted": 3}

resource_labels = {
    "courses.txt": "Public",
    "student_records.txt": "Confidential",
    "exam_answers.txt": "Restricted"
}

user_clearance = {
    "Bob": "Public",
    "Charlie": "Confidential",
    "Alice": "Restricted"
}

def check_mac_access(user, resource):
    """Access is allowed when clearance >= resource classification."""
    if user not in user_clearance or resource not in resource_labels:
        return False
    return (security_levels[user_clearance[user]]
            >= security_levels[resource_labels[resource]])


print("\n========== PART C1: MAC ==========")
print("Bob opens courses.txt:", check_mac_access("Bob", "courses.txt"))
print("Bob opens exam_answers.txt:",
      check_mac_access("Bob", "exam_answers.txt"))
print("Alice opens exam_answers.txt:",
      check_mac_access("Alice", "exam_answers.txt"))


# -------------------- PART C2: ABAC --------------------

from datetime import time

def check_abac_access(attributes, current_time):
    """
    Exam document policy:
    - department must be Computer Science
    - role must be Teacher
    - access must be between 08:00 and 18:00
    """
    permitted_start = time(8, 0)
    permitted_end = time(18, 0)

    return (
        attributes.get("department") == "Computer Science"
        and attributes.get("role") == "Teacher"
        and permitted_start <= current_time <= permitted_end
    )


print("\n========== PART C2: ABAC ==========")
teacher_cs = {"department": "Computer Science", "role": "Teacher"}
student_cs = {"department": "Computer Science", "role": "Student"}
teacher_bio = {"department": "Biology", "role": "Teacher"}

print("CS teacher at 10:00:",
      check_abac_access(teacher_cs, time(10, 0)))
print("CS student at 10:00:",
      check_abac_access(student_cs, time(10, 0)))
print("CS teacher at 20:00:",
      check_abac_access(teacher_cs, time(20, 0)))
print("Biology teacher at 10:00:",
      check_abac_access(teacher_bio, time(10, 0)))


# -------------------- PART C3: RBAC vs ABAC --------------------

print("\n========== RBAC vs ABAC ==========")
# RBAC only checks the role permission.
print("Teacher role has view_grades:",
      check_rbac_access("Charlie", "view_grades"))
# ABAC checks role AND department AND time.
print("Teacher from CS at 10:00 can open exam:",
      check_abac_access(teacher_cs, time(10, 0)))
print("Teacher from Biology at 10:00 can open exam:",
      check_abac_access(teacher_bio, time(10, 0)))
