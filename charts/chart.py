import sqlite3
import matplotlib.pyplot as plt


connection = sqlite3.connect("../database/soc.db")

cursor = connection.cursor()

cursor.execute("SELECT COUNT(*) FROM logs WHERE status='Success'")
success = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM logs WHERE status='Failed'")
failed = cursor.fetchone()[0]

connection.close()


labels = ["Success", "Failed"]
values = [success, failed]

plt.bar(labels, values)

plt.title("Mini SOC Statistics")

plt.xlabel("Status")

plt.ylabel("Attempts")

plt.show()