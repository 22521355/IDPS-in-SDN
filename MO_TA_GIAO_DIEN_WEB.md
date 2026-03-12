# Mô tả các giao diện web của hệ thống SDN IDPS

## Công nghệ xây dựng dịch vụ UI

Dịch vụ UI được xây dựng dựa trên **Flask** - một framework web mã nguồn mở của Python được tối ưu hóa cho việc phát triển ứng dụng web một cách nhanh chóng và linh hoạt. Backend sử dụng Flask kết hợp với **Flask-SocketIO** để hỗ trợ giao tiếp real-time giữa server và client thông qua WebSocket, cho phép cập nhật dữ liệu theo thời gian thực mà không cần reload trang. Giao diện người dùng được xây dựng trên nền tảng **Bootstrap 5** - một framework CSS phổ biến cung cấp các component UI responsive và hiện đại, kết hợp với **Jinja2** template engine để render các trang HTML động. Để hiển thị biểu đồ và đồ thị, hệ thống tích hợp **Chart.js** cho các biểu đồ thống kê (line chart, pie chart) và **vis-network** để hiển thị sơ đồ mạng topology dạng đồ thị tương tác. Các thư viện JavaScript khác bao gồm **Socket.IO client** để xử lý kết nối real-time từ phía client và **Bootstrap Icons** để cung cấp các biểu tượng icon cho giao diện.

Về mặt kỹ thuật, ứng dụng tận dụng cơ chế WebSocket của Flask-SocketIO để duy trì kết nối hai chiều giữa server và client, giúp các thành phần hiển thị (như biểu đồ, bảng flow, cảnh báo) có thể tự động cập nhật (auto-refresh) dữ liệu mới nhất thông qua background thread broadcast định kỳ mỗi 5 giây mà không yêu cầu tải lại toàn bộ trang web, mang lại trải nghiệm mượt mà cho người dùng.

## 1. Dashboard (Trang tổng quan)

Giao diện Dashboard cung cấp cái nhìn tổng quan về trạng thái hệ thống với các thống kê về flow, packet, cuộc tấn công và biểu đồ hiển thị lưu lượng mạng, cùng phần theo dõi hiệu suất control plane.

## 2. Alerts (Trang cảnh báo tấn công)

Trang Alerts hiển thị danh sách các cuộc tấn công đã được phát hiện với thông tin chi tiết về timestamp, IP nguồn/đích, protocol và độ tin cậy, cùng các chỉ số về thời gian phát hiện và phản hồi.

## 3. Flows (Trang quản lý flow đang hoạt động)

Giao diện Flows hiển thị danh sách các luồng đang hoạt động trong mạng SDN với thông tin về IP nguồn/đích, protocol, số packet, bytes và tốc độ truyền tải, được cập nhật theo thời gian thực.

## 4. Blocked Flows (Trang quản lý flow bị chặn)

Trang Blocked Flows quản lý danh sách các flow đã bị hệ thống chặn do phát hiện tấn công hoặc được chặn thủ công bởi người quản trị, cho phép thêm hoặc gỡ bỏ flow khỏi danh sách chặn.

## 5. Rate Limit (Trang quản lý giới hạn tốc độ)

Giao diện Rate Limit hiển thị danh sách các flow đang bị giới hạn tốc độ truyền tải (biện pháp giảm thiểu tạm thời trước khi block hoàn toàn) với thông tin về IP, protocol, switch và thời điểm phát hiện.

## 6. Topology (Trang sơ đồ mạng)

Giao diện Topology cung cấp sơ đồ mạng trực quan hiển thị cấu trúc mạng SDN với các switch và host được kết nối, cho phép người dùng tương tác với đồ thị để xem chi tiết.

## 7. Config (Trang cấu hình hệ thống)

Trang Configuration cho phép người quản trị chỉnh sửa các tham số quan trọng của hệ thống IDPS như detection settings, rate limit settings và xem trạng thái hệ thống.

## 8. IP Lists (Trang quản lý danh sách IP)

Giao diện IP Lists quản lý danh sách IP victim (nạn nhân) và attacker blacklist (danh sách đen tấn công), cho phép theo dõi và quản lý các địa chỉ IP đặc biệt trong hệ thống.

