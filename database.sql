CREATE DATABASE IF NOT EXISTS post_office_db;
USE post_office_db;

CREATE TABLE IF NOT EXISTS customers (
 id INT AUTO_INCREMENT PRIMARY KEY,
 name VARCHAR(100) NOT NULL,
 phone VARCHAR(20) NOT NULL,
 email VARCHAR(120),
 address TEXT NOT NULL,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS parcels (
 id INT AUTO_INCREMENT PRIMARY KEY,
 parcel_no VARCHAR(30) NOT NULL UNIQUE,
 sender_name VARCHAR(100) NOT NULL,
 receiver_name VARCHAR(100) NOT NULL,
 destination VARCHAR(150) NOT NULL,
 parcel_type VARCHAR(40) NOT NULL,
 weight DECIMAL(8,2) NOT NULL,
 charge DECIMAL(10,2) NOT NULL,
 status ENUM('Booked','Dispatched','In Transit','Out for Delivery','Delivered','Returned') DEFAULT 'Booked',
 booking_date DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS savings_accounts (
 id INT AUTO_INCREMENT PRIMARY KEY,
 account_no VARCHAR(30) NOT NULL UNIQUE,
 customer_name VARCHAR(100) NOT NULL,
 balance DECIMAL(12,2) NOT NULL DEFAULT 0,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS payments (
 id INT AUTO_INCREMENT PRIMARY KEY,
 customer_name VARCHAR(100) NOT NULL,
 service VARCHAR(100) NOT NULL,
 amount DECIMAL(10,2) NOT NULL,
 payment_mode ENUM('Cash','UPI','Card','Online') NOT NULL,
 payment_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT IGNORE INTO customers(name,phone,email,address) VALUES
('Aarav Patil','9876543210','aarav@example.com','Kolhapur, Maharashtra'),
('Riya Shah','9876501234','riya@example.com','Pune, Maharashtra');
INSERT IGNORE INTO parcels(parcel_no,sender_name,receiver_name,destination,parcel_type,weight,charge,status,booking_date) VALUES
('PO10001','Aarav Patil','Riya Shah','Pune','Speed Post',0.50,80,'In Transit',CURDATE()),
('PO10002','Riya Shah','Aarav Patil','Kolhapur','Registered Parcel',1.20,120,'Delivered',CURDATE());
INSERT IGNORE INTO savings_accounts(account_no,customer_name,balance) VALUES
('SB10001','Aarav Patil',2500.00),('SB10002','Riya Shah',5000.00);
