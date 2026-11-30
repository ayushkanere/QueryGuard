/**
 * QueryGuard — Built-in Test Suite Samples
 * Preserves all original test code snippets for SQL injection testing and safe query patterns.
 */

export const SAMPLES = {
  concat: `username = input("Enter username: ")
query = "SELECT * FROM users WHERE username = '" + username + "'"
cursor.execute(query)`,

  long: `department = input("Enter department name: ")

query = """
SELECT
    d.department_name,
    COUNT(s.student_id) AS total_students
FROM students s
INNER JOIN departments d
    ON s.department_id = d.department_id
WHERE d.department_name = '""" + department + """'
GROUP BY d.department_name
HAVING COUNT(s.student_id) > 10
ORDER BY total_students DESC
"""

cursor.execute(query)`,

  fstring: `user_id = request.args.get("id")
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)`,

  format: `user_name = request.form.get("name")
query = "SELECT * FROM accounts WHERE name = '{}'".format(user_name)
cursor.execute(query)`,

  percent: `auth_token = sys.argv[1]
query = "SELECT * FROM sessions WHERE token = '%s'" % auth_token
cursor.execute(query)`,

  multivar: `user_id = input("ID: ")
student_id = user_id
value = student_id
query = "SELECT * FROM students WHERE id = " + value
cursor.execute(query)`,

  multiline: `category = input("Category: ")
query = (
    "SELECT item_name, price "
    "FROM inventory "
    "WHERE category_name = '" + category + "'"
)
cursor.execute(query)`,

  join: `dept_id = request.args.get("dept")
query = "SELECT e.name, d.name FROM employees e JOIN departments d ON e.dept_id = d.id WHERE d.id = " + dept_id
cursor.execute(query)`,

  safe_param: `user_id = input("Enter user ID: ")
query = "SELECT * FROM students WHERE id = %s"
cursor.execute(query, (user_id,))`,

  safe_const: `query = "SELECT id, name, created_at FROM system_logs ORDER BY created_at DESC"
cursor.execute(query)`,

  safe_join: `query = """
SELECT
    d.department_name,
    COUNT(s.student_id) AS total_students,
    AVG(s.marks) AS average_marks
FROM students s
INNER JOIN departments d
    ON s.department_id = d.department_id
GROUP BY d.department_name
HAVING AVG(s.marks) >= 60
ORDER BY average_marks DESC
"""

cursor.execute(query)`,

  college_sql: `SELECT
    d.department_name,
    COUNT(s.student_id) AS total_students
FROM students s
INNER JOIN departments d
    ON s.department_id = d.department_id
GROUP BY d.department_name
HAVING COUNT(s.student_id) > 10
ORDER BY total_students DESC;`
};

/**
 * Retrieve sample code by identifier key.
 * @param {string} key
 * @returns {string|null}
 */
export function getSample(key) {
  return SAMPLES[key] || null;
}

/**
 * Returns all available sample keys.
 * @returns {string[]}
 */
export function getSampleKeys() {
  return Object.keys(SAMPLES);
}
