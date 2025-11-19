FROM python:3.14-slim

# 设置工作目录（容器内的目录，固定）
WORKDIR /app

# 安装依赖：仅需requests（脚本核心依赖）
# --no-cache-dir：避免缓存，减小镜像体积
RUN pip install --no-cache-dir requests

# 关闭Python字节码生成（减小容器体积，可选）
ENV PYTHONDONTWRITEBYTECODE=1
# 关闭Python缓冲输出（日志实时显示，方便排查）
# 复制本地的ddns.py脚本到容器的/app目录下
COPY ddns.py /app/

# 创建日志文件（确保权限可写）
RUN touch /app/ddns.log && chmod 666 /app/ddns.log

# 容器启动时执行的命令（固定，启动Python脚本）
CMD ["python", "/app/ddns.py"]