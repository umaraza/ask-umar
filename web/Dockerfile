FROM nginx:alpine
ENV BACKEND_HOST=localhost
COPY default.conf.template /etc/nginx/templates/default.conf.template
COPY public/ /usr/share/nginx/html/
