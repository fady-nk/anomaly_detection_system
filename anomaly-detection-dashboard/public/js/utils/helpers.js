export const formatDate = (date) => {
    return new Date(date).toLocaleString();
};

export const handleError = (error, defaultMessage = 'An error occurred') => {
    console.error(error);
    alert(defaultMessage);
}; 