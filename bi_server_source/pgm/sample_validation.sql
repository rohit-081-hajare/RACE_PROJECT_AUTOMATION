/*
 Project: RACE_PROJECT_AUTOMATION
 JIRA: RACEBI-1301
 Purpose: Sample SQL validation
*/

CREATE TABLE sample_employee (
    employee_id INT PRIMARY KEY,
    employee_name VARCHAR(100),
    department VARCHAR(50),
    salary DECIMAL(12,2)
);

INSERT INTO sample_employee
    (employee_id, employee_name, department, salary)
VALUES
    (1, 'Alice', 'IT', 75000.00),
    (2, 'Bob', 'Finance', 65000.00),
    (3, 'Charlie', 'Analytics', 80000.00);

SELECT
    employee_id,
    employee_name,
    department,
    salary
FROM sample_employee
WHERE salary > 60000
ORDER BY salary DESC;

SELECT COUNT(*) AS total_records
FROM sample_employee;
