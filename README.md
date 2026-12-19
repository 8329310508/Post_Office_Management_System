# Post Office Management System
**Mini/Big project for Second-Year B.Sc. Computer Science**  
Technology: Python, Flask, MySQL, HTML, CSS, Bootstrap-style responsive layout.

## Modules
1. Dashboard – counts and recent parcel bookings.
2. Customer Management – add, view and delete customer records.
3. Parcel Booking – book parcels and view bookings.
4. Parcel Tracking – search by unique parcel number.
5. Parcel Status – update status (Booked, Dispatched, In Transit, Out for Delivery, Delivered, Returned).
6. Savings Accounts – create and view sample savings-account records.
7. Payments – record and view service payments.

## Requirements
- Python 3.10 or newer
- MySQL Server (or XAMPP MySQL)
- A web browser

## Setup on Windows
1. Extract the ZIP file.
2. Open the project folder in VS Code.
3. Start MySQL in MySQL Workbench or XAMPP.
4. Open MySQL Workbench/phpMyAdmin and run the complete `database.sql` file.
5. Open `app.py` and set your MySQL password in `DB_CONFIG`. The default is blank.
6. Open Terminal in the project folder and run:

```bash
py -m venv venv
venv\\Scripts\\activate
pip install -r requirements.txt
py app.py
```

7. Open `http://127.0.0.1:5000/` in your browser.

## Demo data
The SQL script inserts sample customers, parcels and accounts. Try tracking parcel `PO10001` or `PO10002`.

## Screenshots for your project report
Capture these pages after running the project:
- Dashboard
- Customer Management (after adding a customer)
- Parcel Booking (after booking a parcel)
- Parcel Tracking (search `PO10001`)
- Savings Accounts
- Payments

## Important notes
- This is an educational college project, not official India Post software.
- The project uses a local MySQL database. Keep your database password private.
- For a real deployment, add login/roles, CSRF protection, stronger validation, audit logs and secure configuration.
