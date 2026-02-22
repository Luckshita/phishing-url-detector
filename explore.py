import pandas as pd

# Load the dataset
df = pd.read_csv('dataset_phishing.csv')

# Let's explore it
print("Shape of dataset:", df.shape)
print("\nFirst 5 rows:")
print(df.head())
print("\nColumn names:")
print(df.columns.tolist())
print("\nHow many phishing vs legitimate URLs:")
print(df['status'].value_counts())


