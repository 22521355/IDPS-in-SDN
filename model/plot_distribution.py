import matplotlib
matplotlib.use("Agg")  # Use non-interactive backend
import matplotlib.pyplot as plt

# Data for pie charts
training_data = {
    'Benign': 60.7,
    'Malicious': 39.3
}

validation_data = {
    'Benign': 61.7,
    'Malicious': 38.3
}

# Colors
colors = ['#2ecc71', '#e74c3c']  # Green for benign, Red for malicious

# Create figure with 2 subplots
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 7))

# Training Set Distribution
ax1.pie(
    training_data.values(),
    labels=training_data.keys(),
    autopct='%1.1f%%',
    colors=colors,
    startangle=90,
    textprops={'fontsize': 12, 'fontweight': 'bold'}
)
ax1.set_title('Training Set Distribution', fontsize=14, fontweight='bold', pad=20)

# Validation Set Distribution
ax2.pie(
    validation_data.values(),
    labels=validation_data.keys(),
    autopct='%1.1f%%',
    colors=colors,
    startangle=90,
    textprops={'fontsize': 12, 'fontweight': 'bold'}
)
ax2.set_title('Validation Set Distribution', fontsize=14, fontweight='bold', pad=20)

plt.tight_layout()

# Save the figure
import os
os.makedirs("img", exist_ok=True)
output_path = "img/dataset_distribution.png"
plt.savefig(output_path, dpi=300, bbox_inches='tight')
print(f"✅ Biểu đồ đã được lưu tại: {output_path}")

plt.close()

