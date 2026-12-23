"""Loading the dataset and picking the right rows for each purpose."""
import pandas as pd

from detection.features import FEATURE_NAMES


def load_dataset(path):
    df = pd.read_csv(path)
    df["holdout"] = df["holdout"].astype(int).astype(bool)
    return df


def train_rows(df):
    """Labelled (0/1) windows of NON-holdout scenarios: the only rows allowed to train or tune anything."""
    return df[(df["label"].isin([0, 1])) & (~df["holdout"])]


def holdout_rows(df):
    return df[(df["label"].isin([0, 1])) & (df["holdout"])]


def feature_stats(benign_df, features=FEATURE_NAMES):
    return {f: (float(benign_df[f].mean()), float(benign_df[f].std() or 0.0)) for f in features}
