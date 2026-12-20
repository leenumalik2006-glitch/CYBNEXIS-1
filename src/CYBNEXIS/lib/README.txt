Place the following JAR files in this directory before building:

1. mysql-connector-j-8.0.33.jar  (or newer 8.x)
   Download: https://dev.mysql.com/downloads/connector/j/
   Select: Platform Independent → ZIP archive → extract the JAR

2. openpdf-1.3.30.jar  (or newer)
   Download: https://github.com/LibrePDF/OpenPDF/releases
   The app will fall back to plain-text reports if this JAR is absent.

After placing the JARs here, run:
   ant run       (from project root, requires Apache Ant)
   
Or open the project in NetBeans IDE and press F6.
