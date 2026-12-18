"""Chinese/Vietnamese feedback for the shop floor. Never translate stored values."""

_MESSAGES = {
    "上一頁": "Trang trước",
    "下一頁": "Trang sau",
    "第 {page} / {pages} 頁": "Trang {page} / {pages}",
    "報工查詢分頁": "Phân trang lịch sử báo công",
    "密碼已更新。": "Đã cập nhật mật khẩu.",
    "投入人數請填寫大於零的整數。": "Số người tham gia phải là số nguyên lớn hơn 0.",
    "下工時間不可早於上工時間。": "Giờ kết thúc không được trước giờ bắt đầu.",
    "請填寫原上工日的實際下工時間，格式為 HH:mm 或 HH:mm:ss。":
        "Nhập giờ kết thúc thực tế của ngày bắt đầu theo định dạng HH:mm hoặc HH:mm:ss.",
    "實際下工時間不可早於原上工時間。": "Giờ kết thúc thực tế không được trước giờ bắt đầu đã ghi nhận.",
    "不良數量不可超過實際投入量。": "Số lượng lỗi không được vượt quá số lượng đầu vào thực tế.",
    "請先完成最早一筆跨日報工的下工資料。": "Hãy ghi nhận giờ kết thúc cho lần báo công cũ nhất trước.",
    "報工狀態已更新，請重新掃描品項 QR Code 上工。":
        "Trạng thái báo công đã thay đổi. Hãy quét lại mã QR mặt hàng để bắt đầu.",
    "這張表單的報工狀態已更新，請確認目前紀錄。":
        "Trạng thái báo công đã thay đổi. Hãy kiểm tra lại bản ghi hiện tại.",
    "同名品項已存在，可直接列印清單中的 QR Code。":
        "Tên mặt hàng đã tồn tại. Bạn có thể in mã QR ngay trong danh sách.",
    "品項已建立，可列印 QR Code。": "Đã tạo mặt hàng. Bạn có thể in mã QR.",
    "只有管理員或品項建立者可以編輯品項。": "Chỉ quản trị viên hoặc người tạo mặt hàng mới có thể chỉnh sửa mặt hàng.",
    "品項已更新，請從品項清單重新開啟。": "Mặt hàng đã thay đổi. Hãy mở lại từ danh sách mặt hàng.",
    "品項沒有變更。": "Mặt hàng không thay đổi.",
    "請選擇有效的品項種類。": "Hãy chọn loại mặt hàng hợp lệ.",
    "品項種類已變更，請確認種類及下工資料後再儲存。":
        "Loại mặt hàng đã thay đổi. Hãy kiểm tra loại và thông tin kết thúc trước khi lưu.",
    "只有半成品下工時可填損耗率。": "Chỉ nhập tỷ lệ hao hụt khi kết thúc công việc với bán thành phẩm.",
    "損耗率請填 0 到 100 的數字，最多兩位小數，不含 %。":
        "Nhập tỷ lệ hao hụt từ 0 đến 100, tối đa 2 chữ số thập phân, không nhập dấu %.",
    "同名品項已存在，請使用其他名稱。": "Tên mặt hàng đã tồn tại. Hãy chọn tên khác.",
    "品項已更新，原 QR Code 可繼續使用。": "Đã cập nhật mặt hàng. Bạn vẫn có thể dùng mã QR cũ.",
    "請先勾選要列印的標籤。": "Hãy chọn nhãn cần in trước.",
    "所選標籤編號無效。": "Mã nhãn đã chọn không hợp lệ.",
    "找不到所選的品項。": "Không tìm thấy mặt hàng đã chọn.",
    "查詢編號無效。": "Mã tra cứu không hợp lệ.",
    "請輸入有效的起訖日期。": "Hãy nhập khoảng ngày hợp lệ.",
    "開始日期必須早於或等於結束日期。": "Ngày bắt đầu không được sau ngày kết thúc.",
    "請選擇清單內的品項。": "Hãy chọn một mặt hàng trong danh sách.",
    "請輸入有效的上工時間。": "Hãy nhập giờ bắt đầu hợp lệ.",
    "請輸入有效的下工時間。": "Hãy nhập giờ kết thúc hợp lệ.",
    "編輯報工時無法變更人員或報工狀態。": "Không thể thay đổi người báo công hoặc trạng thái khi chỉnh sửa.",
    "請從清單選擇品項。": "Hãy chọn một mặt hàng trong danh sách.",
    "上工時間須在原上工日內。": "Giờ bắt đầu phải thuộc ngày bắt đầu đã ghi nhận.",
    "上工時間不能晚於目前時間。": "Giờ bắt đầu không được sau thời điểm hiện tại.",
    "這筆報工仍在進行中，請從下工表單送出下工資料。":
        "Công việc vẫn đang thực hiện. Hãy gửi thông tin qua biểu mẫu kết thúc.",
    "此品項已有一筆進行中的報工。": "Mặt hàng này đã có một lần báo công đang thực hiện.",
    "下工時間須在上工時間之後或相同，且不能晚於目前時間。":
        "Giờ kết thúc không được trước giờ bắt đầu hoặc sau thời điểm hiện tại.",
    "調整已下工紀錄的時間時，上工與下工須在同一天。":
        "Khi chỉnh sửa, giờ bắt đầu và giờ kết thúc phải thuộc cùng một ngày.",
    "這筆報工已更新，請從報工查詢重新開啟。": "Bản ghi đã thay đổi. Hãy mở lại từ mục Tra cứu báo công.",
    "僅限系統管理員刪除報工。": "Chỉ quản trị viên mới có thể xóa bản ghi báo công.",
    "報工紀錄已儲存。": "Đã lưu bản ghi báo công.",
    "這筆報工沒有變更。": "Bản ghi báo công không có thay đổi.",
    "報工紀錄已刪除。": "Đã xóa bản ghi báo công.",
    "錯誤": "Lỗi",
    "請確認送出的資料": "Vui lòng kiểm tra dữ liệu đã gửi",
    "表單已過期，請重新載入頁面後再試。": "Biểu mẫu đã hết hạn. Hãy tải lại trang và thử lại.",
    "此帳號無法進行這項操作": "Tài khoản này không thể thực hiện thao tác này",
    "找不到這個頁面": "Không tìm thấy trang này",
    "目前無法完成操作": "Hiện không thể hoàn tất thao tác",
    "請確認報工連結或重新掃描品項 QR Code。": "Hãy kiểm tra liên kết báo công hoặc quét lại mã QR mặt hàng.",
    "返回製造報工": "Quay lại trang báo công sản xuất",
}


def bilingual_message(source, **values):
    translation = _MESSAGES.get(source)
    # Free text, including item names in success messages, is already complete.
    if translation is None:
        return source
    return f"{source}({translation})".format_map(values)
