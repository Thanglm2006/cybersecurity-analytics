# UNSW-NB15 Dataset

This project uses the UNSW-NB15 dataset, published by UNSW Canberra at the Australian Defence Force Academy. The data was generated in the Cyber Range Lab using IXIA PerfectStorm, combining normal network traffic with synthesized attack behavior. Argus, Bro-IDS, and additional algorithms were used to produce traffic features.

Official source and download instructions:
[The UNSW-NB15 Dataset - UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

## Overview

- The full dataset contains 2,540,044 records across four CSV files.
- It has 49 features, described in `UNSW-NB15_features.csv`.
- Labels cover normal traffic and nine attack categories: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, and Worms.
- UNSW also provides a training set with 175,341 records and a test set with 82,332 records.

## Project Data Layout

```text
data/
  metadata/
    NUSW-NB15_features.csv
    UNSW-NB15_LIST_EVENTS.csv
  raw/
    NUSW-NB15_features.csv
    UNSW-NB15_LIST_EVENTS.csv
    UNSW-NB15_1.csv
    UNSW-NB15_2.csv
    UNSW-NB15_3.csv
    UNSW-NB15_4.csv
    UNSW_NB15_training-set.csv
    UNSW_NB15_testing-set.csv
```

`data/raw/` contains the CSV inputs for ETL. CSV files in this directory are ignored by Git to keep large data files out of the repository. The two small metadata files are stored in `data/metadata/` and can be committed with the source code.

The feature description file is usually named `UNSW-NB15_features.csv`; the copy currently in this project is named `NUSW-NB15_features.csv`. Keep the existing filename if the ETL code refers to it, or update the code when standardizing the name.

## Downloading the Data

Download the CSV files from the UNSW Research page above and place the ETL input files in `data/raw/`. UNSW lists the four-part CSV dataset, a ground-truth table, an event list, a feature description file, and separate training and test sets. The exact contents of `data/raw/` depend on which files you download; you do not need to download the metadata files again if they are already present in `data/metadata/`.

## Citation and Usage

UNSW grants use of the dataset for academic research and asks users to cite the related publications. Check the source page for current requirements and cite the following papers when using the dataset:

1. Moustafa, Nour, and Jill Slay. "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)." *Military Communications and Information Systems Conference (MilCIS)*, 2015.
2. Moustafa, Nour, and Jill Slay. "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset." *Information Security Journal: A Global Perspective*, 2016.

This README records the dataset source and does not replace the terms of use on the UNSW website.
