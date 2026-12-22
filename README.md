# UNSW-NB15 dataset

Project nay su dung bo du lieu UNSW-NB15 do UNSW Canberra tai Australian Defence Force Academy cong bo. Du lieu duoc tao trong Cyber Range Lab bang IXIA PerfectStorm, ket hop luu luong mang binh thuong voi cac hanh vi tan cong tong hop. Argus, Bro-IDS va cac thuat toan xu ly duoc dung de tao cac dac trung luu luong.

Nguon chinh thuc va huong dan tai du lieu:
[The UNSW-NB15 Dataset - UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

## Tong quan

- Tong bo du lieu goc co 2,540,044 ban ghi trong bon file CSV.
- Bo dac trung co 49 truong, duoc mo ta trong `UNSW-NB15_features.csv`.
- Cac nhan gom luu luong binh thuong va chin nhom tan cong: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode va Worms.
- Trang UNSW cung cap them bo train 175,341 ban ghi va bo test 82,332 ban ghi.

## Cau truc trong project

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

`data/raw/` la noi dat cac CSV dau vao cho ETL. Cac file CSV trong thu muc nay duoc Git ignore de tranh day cac tep lon len repository. Hai file mo ta nhe duoc luu trong `data/metadata/` va co the commit cung ma nguon.

Ten file dac trung trong bo du lieu UNSW thuong duoc viet la `UNSW-NB15_features.csv`; file hien co trong project mang ten `NUSW-NB15_features.csv`. Hay giu dung ten file ma ETL dang tham chieu hoac doi ten dong bo trong ma nguon neu can chuan hoa.

## Tai du lieu

Tai cac CSV tu trang UNSW Research o tren va dat cac file dau vao tai `data/raw/`. Trang UNSW liet ke bo CSV chia thanh bon phan, bang ground truth, danh sach su kien, file mo ta dac trung, va cac bo train/test rieng. Noi dung thu muc `data/raw/` tuy thuoc vao cac tep da tai; khong can tai lai cac file metadata neu da co trong `data/metadata/`.

## Trich dan va quyen su dung

Trang UNSW cho phep su dung bo du lieu cho nghien cuu hoc thuat va yeu cau trich dan cac cong trinh lien quan. Khi su dung, hay kiem tra trang nguon de xem yeu cau hien hanh va trich dan cac bai bao sau:

1. Moustafa, Nour, and Jill Slay. "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)." *Military Communications and Information Systems Conference (MilCIS)*, 2015.
2. Moustafa, Nour, and Jill Slay. "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset." *Information Security Journal: A Global Perspective*, 2016.

README nay chi ghi nhan nguon du lieu; khong thay the dieu khoan su dung tren trang UNSW.
