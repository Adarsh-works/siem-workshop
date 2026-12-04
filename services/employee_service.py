"""Employee directory CRUD and search service."""

from __future__ import annotations

from datetime import date

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.logging_config import PortalLogger
from models.employee import Employee
from services.auth_service import validate_email


def _parse_date(val: str | date | None) -> date | None:
    if isinstance(val, date):
        return val
    if not val:
        return None
    try:
        return date.fromisoformat(str(val).strip())
    except ValueError:
        return None


def query_employees(db: Session, q: str = "", department: str = "", status: str = ""):
    query = db.query(Employee)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            or_(
                Employee.employee_code.ilike(like_q),
                Employee.full_name.ilike(like_q),
                Employee.email.ilike(like_q),
                Employee.job_title.ilike(like_q),
            )
        )
    if department in Employee.VALID_DEPARTMENTS:
        query = query.filter(Employee.department == department)
    if status in Employee.VALID_STATUSES:
        query = query.filter(Employee.employment_status == status)
    return query.order_by(Employee.created_at.desc())


def create_employee(
    db: Session,
    data: dict,
    *,
    actor_username: str,
    actor_id: int,
    logger: PortalLogger,
) -> tuple[Employee | None, str | None, int]:
    code = (data.get("employee_code") or "").strip().upper()
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    department = (data.get("department") or "").strip()
    job_title = (data.get("job_title") or "").strip()
    status = (data.get("employment_status") or "active").strip()
    phone = (data.get("phone") or "").strip()[:32] or None
    hire_date = _parse_date(data.get("hire_date")) or date.today()

    if (
        not code
        or not full_name
        or not validate_email(email)
        or department not in Employee.VALID_DEPARTMENTS
        or not job_title
        or status not in Employee.VALID_STATUSES
    ):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid employee creation payload by '{actor_username}'",
            severity="WARNING",
            status_code=400,
        )
        return None, "Valid employee code, name, email, department, job title, and status are required.", 400

    if db.query(Employee).filter(or_(Employee.employee_code == code, Employee.email == email)).first():
        return None, "Employee code or email already exists.", 409

    emp = Employee(
        employee_code=code,
        full_name=full_name,
        email=email,
        department=department,
        job_title=job_title,
        employment_status=status,
        phone=phone,
        hire_date=hire_date,
        created_by_id=actor_id,
    )
    db.add(emp)
    db.commit()
    db.refresh(emp)

    logger.log_event(
        "application",
        "EMPLOYEE_CREATED",
        f"User '{actor_username}' added employee {emp.employee_code} ({emp.full_name})",
        severity="INFO",
        status_code=201,
        details={"employee_id": emp.id, "employee_code": emp.employee_code, "department": emp.department},
    )
    return emp, None, 201


def update_employee(
    db: Session,
    emp: Employee,
    data: dict,
    *,
    actor_username: str,
    logger: PortalLogger,
    partial: bool = False,
) -> tuple[bool, str | None, int]:
    if not partial or "employee_code" in data:
        code = (data.get("employee_code") or "").strip().upper()
        if not code:
            return False, "Employee code is required.", 400
        conflict = db.query(Employee).filter(Employee.employee_code == code, Employee.id != emp.id).first()
        if conflict:
            return False, "Employee code already exists.", 409
        emp.employee_code = code

    if not partial or "full_name" in data:
        name = (data.get("full_name") or "").strip()
        if not name:
            return False, "Full name is required.", 400
        emp.full_name = name

    if not partial or "email" in data:
        email = (data.get("email") or "").strip().lower()
        if not validate_email(email):
            return False, "Valid email is required.", 400
        conflict = db.query(Employee).filter(Employee.email == email, Employee.id != emp.id).first()
        if conflict:
            return False, "Email already exists.", 409
        emp.email = email

    if not partial or "department" in data:
        dept = (data.get("department") or "").strip()
        if dept not in Employee.VALID_DEPARTMENTS:
            return False, "Invalid department selected.", 400
        emp.department = dept

    if not partial or "job_title" in data:
        title = (data.get("job_title") or "").strip()
        if not title:
            return False, "Job title is required.", 400
        emp.job_title = title

    if not partial or "employment_status" in data:
        status = (data.get("employment_status") or "").strip()
        if status not in Employee.VALID_STATUSES:
            return False, "Invalid employment status.", 400
        emp.employment_status = status

    if "phone" in data:
        emp.phone = (data.get("phone") or "").strip()[:32] or None

    if "hire_date" in data and data.get("hire_date"):
        parsed = _parse_date(data.get("hire_date"))
        if parsed is None:
            return False, "Invalid hire_date format (expected YYYY-MM-DD).", 400
        emp.hire_date = parsed

    db.commit()
    db.refresh(emp)
    logger.log_event(
        "application",
        "EMPLOYEE_UPDATED",
        f"User '{actor_username}' updated employee {emp.employee_code}",
        severity="INFO",
        status_code=200,
        details={"employee_id": emp.id, "employee_code": emp.employee_code, "department": emp.department},
    )
    return True, None, 200


def delete_employee(db: Session, emp: Employee, *, actor_username: str, logger: PortalLogger) -> None:
    emp_id = emp.id
    emp_code = emp.employee_code
    db.delete(emp)
    db.commit()
    logger.log_event(
        "application",
        "EMPLOYEE_DELETED",
        f"User '{actor_username}' deleted employee {emp_code}",
        severity="WARNING",
        status_code=200,
        details={"employee_id": emp_id, "employee_code": emp_code},
    )
